"""Rules of Engagement (roe.yaml) schema, canonical JSON signing (sshsig/HMAC), and scope checks."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import Field

from jamie.core.blackboard import canonical_json
from jamie.core.schemas import CheckpointId, StrictModel

SSHSIG_NAMESPACE = "jamie-roe@v1"

_BLOCKED_METADATA_IPV4 = ipaddress.IPv4Network("169.254.169.254/32")
_BLOCKED_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_BLOCKED_6TO4_V6 = ipaddress.IPv6Network("2002::/16")
_BLOCKED_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")


class RoEValidationError(PermissionError):
    """Raised when roe.yaml fails signature, time-window, or schema validation."""


class TimeWindow(StrictModel):
    start: str
    end: str

    def is_active(self, now_utc: datetime | None = None) -> bool:
        now = now_utc or datetime.now(UTC)
        start_dt = datetime.fromisoformat(self.start.replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(self.end.replace("Z", "+00:00"))
        return start_dt <= now <= end_dt


class SignatureBlock(StrictModel):
    scheme: str = Field(pattern=r"^(sshsig|hmac-sha256)$")
    signer: str = Field(min_length=1, max_length=256)
    value: str = Field(default="")


class AuthorizationBlock(StrictModel):
    asset_owner: str = Field(min_length=1, max_length=256)
    contact: str = Field(min_length=1, max_length=256)
    window_utc: TimeWindow
    legal_basis: str = Field(min_length=1, max_length=256)
    signature: SignatureBlock


class AutonomyBlock(StrictModel):
    tier: int = Field(ge=0, le=3)
    checkpoints: list[CheckpointId] = Field(
        default_factory=lambda: [CheckpointId.CP_2, CheckpointId.CP_4, CheckpointId.CP_6]
    )
    always_confirm_exploits: bool = False
    checkpoint_timeout_s: int = Field(default=3600, ge=60, le=86400 * 7)
    optional_agents: list[str] = Field(default_factory=list)


class ScopeBlock(StrictModel):
    repos: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    network_mode: str = Field(default="docker_internal", pattern=r"^(docker_internal|egress_proxy)$")


class BudgetsBlock(StrictModel):
    max_retries_per_finding: int = Field(default=3, ge=1, le=10)
    max_tokens_per_finding: int = Field(default=120000, ge=1000)
    max_cost_usd_mission: float = Field(default=5.0, ge=0.0)


class IdentityFixture(StrictModel):
    vault_secret_env: str = Field(min_length=1, max_length=128)


class ResourceFixture(StrictModel):
    path: str = Field(min_length=1, max_length=512)
    owner: str = Field(min_length=1, max_length=128)
    canary_ref: str = Field(min_length=1, max_length=128)


class CanaryFixture(StrictModel):
    vault_secret_env: str | None = None
    channel: str | None = None
    listener: str | None = None


class FixturesBlock(StrictModel):
    identities: dict[str, IdentityFixture] = Field(default_factory=dict)
    resources: dict[str, ResourceFixture] = Field(default_factory=dict)
    canaries: dict[str, CanaryFixture] = Field(default_factory=dict)


class RoEConfig(StrictModel):
    version: str = Field(pattern=r"^1\.0$")
    mission_id: str = Field(min_length=1, max_length=128)
    authorization: AuthorizationBlock
    autonomy: AutonomyBlock
    scope: ScopeBlock
    budgets: BudgetsBlock = Field(default_factory=BudgetsBlock)
    fixtures: FixturesBlock = Field(default_factory=FixturesBlock)


def canonical_roe_bytes(raw_dict: dict[str, Any]) -> bytes:
    """Strip authorization.signature.value and serialize remaining object to canonical UTF-8 JSON (§7.1)."""
    stripped = _deep_copy_without_sig(raw_dict)
    return canonical_json(stripped).encode("utf-8")


def _deep_copy_without_sig(obj: dict[str, Any]) -> dict[str, Any]:
    copy_dict: dict[str, Any] = {}
    for key, val in obj.items():
        if key == "authorization" and isinstance(val, dict):
            auth_copy = dict(val)
            if isinstance(auth_copy.get("signature"), dict):
                sig_copy = dict(auth_copy["signature"])
                sig_copy.pop("value", None)
                auth_copy["signature"] = sig_copy
            copy_dict[key] = auth_copy
        else:
            copy_dict[key] = val
    return copy_dict


def sign_roe_hmac(raw_dict: dict[str, Any], secret_key: str) -> str:
    """Compute hex HMAC-SHA256 over canonical_roe_bytes of the validated RoEConfig."""
    validated = RoEConfig.model_validate(raw_dict).model_dump(mode="json")
    payload = canonical_roe_bytes(validated)
    return hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def validate_roe_window(
    roe: RoEConfig,
    *,
    warn_days: int = 90,
    now_utc: datetime | None = None,
) -> str | None:
    """Fail closed if RoE window is inactive; return a warning message if expiring within `warn_days`."""
    now = now_utc or datetime.now(UTC)
    if not roe.authorization.window_utc.is_active(now):
        raise RoEValidationError(
            f"RoE authorization window is not active: {roe.authorization.window_utc.start} .. {roe.authorization.window_utc.end}"
        )
    end_dt = datetime.fromisoformat(roe.authorization.window_utc.end.replace("Z", "+00:00"))
    remaining_days = (end_dt - now).total_seconds() / 86400.0
    if remaining_days < warn_days:
        return (
            f"WARNING: RoE {roe.mission_id!r} expires in {remaining_days:.1f} days "
            f"({roe.authorization.window_utc.end}); rotate with `jamie roe sign --window-days 90`."
        )
    return None


def verify_roe_authorization(
    roe: RoEConfig,
    *,
    hmac_key: str | None = None,
    allowed_signers_file: Path | None = None,
    now_utc: datetime | None = None,
) -> None:
    """Fail-closed verification of RoE time window and cryptographic signature (§7.1)."""
    validate_roe_window(roe, warn_days=0, now_utc=now_utc)

    sig = roe.authorization.signature
    if not sig.value:
        raise RoEValidationError("RoE authorization.signature.value is empty")

    payload = canonical_roe_bytes(roe.model_dump(mode="json"))

    if sig.scheme == "hmac-sha256":
        if not hmac_key:
            raise RoEValidationError("HMAC key required to verify hmac-sha256 RoE signature")
        expected = hmac.new(hmac_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig.value.strip()):
            raise RoEValidationError("RoE HMAC-SHA256 signature verification failed")
        return

    if sig.scheme == "sshsig":
        if allowed_signers_file is None or not allowed_signers_file.is_file():
            raise RoEValidationError("allowed_signers_file is required for sshsig verification")
        with tempfile.TemporaryDirectory(prefix="jamie-sshsig-") as td:
            sig_path = Path(td) / "roe.sig"
            sig_path.write_text(sig.value, encoding="utf-8")
            proc = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed_signers_file),
                    "-I",
                    sig.signer,
                    "-n",
                    SSHSIG_NAMESPACE,
                    "-s",
                    str(sig_path),
                ],
                input=payload,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RoEValidationError(
                    f"RoE OpenSSH sshsig verification failed: {proc.stderr.decode('utf-8', errors='replace').strip()}"
                )
        return

    raise RoEValidationError(f"Unsupported RoE signature scheme: {sig.scheme!r}")


def load_roe(path: Path) -> RoEConfig:
    """Safely load and validate a roe.yaml file with yaml.safe_load."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise RoEValidationError("roe.yaml must parse to a YAML mapping")
    return RoEConfig.model_validate(raw)


def normalize_hostname(host: str) -> str:
    """Normalize Unicode hostnames via punycode (IDNA) per §7.2."""
    return host.strip().rstrip(".").encode("idna").decode("ascii").lower()


def is_blocked_metadata_host(host: str) -> bool:
    """Return True if host is a cloud metadata IP (IPv4, IPv4-mapped IPv6, 6to4, or link-local)."""
    cleaned = host.strip().strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _BLOCKED_METADATA_IPV4 or addr in _BLOCKED_LINK_LOCAL_V4
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped in _BLOCKED_METADATA_IPV4 or addr.ipv4_mapped in _BLOCKED_LINK_LOCAL_V4
    return addr in _BLOCKED_6TO4_V6 or addr in _BLOCKED_LINK_LOCAL_V6


def url_in_scope(url: str, roe: RoEConfig) -> bool:
    """Check URL scheme/host/port against roe.scope.urls and block cloud metadata hosts."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if is_blocked_metadata_host(parsed.hostname):
        return False
    norm_host = normalize_hostname(parsed.hostname)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    for allowed in roe.scope.urls:
        ap = urlparse(allowed)
        if not ap.hostname:
            continue
        allowed_host = normalize_hostname(ap.hostname)
        allowed_port = ap.port or (443 if ap.scheme == "https" else 80)
        if parsed.scheme == ap.scheme and norm_host == allowed_host and port == allowed_port:
            return True
    return False


def repo_in_scope(
    target_repo: Path,
    roe: RoEConfig,
    *,
    base_dirs: list[Path] | None = None,
) -> bool:
    """Fail-closed check that `target_repo` is equal to or inside an authorized `roe.scope.repos` entry."""
    if not roe.scope.repos:
        return False
    resolved_target = target_repo.resolve()
    search_bases = list(base_dirs or []) + [Path.cwd()]
    for raw_entry in roe.scope.repos:
        entry_path = Path(raw_entry)
        candidates = (
            [entry_path.resolve()]
            if entry_path.is_absolute()
            else [(base / entry_path).resolve() for base in search_bases]
        )
        for allowed_root in candidates:
            if resolved_target == allowed_root or resolved_target.is_relative_to(allowed_root):
                return True
    return False

