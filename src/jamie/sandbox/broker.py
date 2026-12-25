"""Hardened Docker CLI SandboxBroker (shell=False, --internal zero-egress, non-root, cap-drop ALL)."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jamie.models.redactor import Redactor, SecretsVault

_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_SAFE_IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{1,255}$")


class SandboxError(RuntimeError):
    """Raised when sandbox execution or configuration violates hardening rules."""


@dataclass(frozen=True)
class SandboxLimits:
    cpus: str = "1.0"
    memory_mb: int = 512
    pids_limit: int = 128
    timeout_s: int = 60
    tmpfs_size_mb: int = 64
    user: str = "1000:1000"


@dataclass(frozen=True)
class ContainerResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass
class GatewayHttpResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""


def _validate_identifier(value: str, label: str) -> str:
    if not _SAFE_NAME_RE.match(value):
        raise SandboxError(f"Unsafe {label}: {value!r}")
    return value


def _validate_image(image: str, *, allow_unpinned: bool = False) -> str:
    if not _SAFE_IMAGE_RE.match(image):
        raise SandboxError(f"Invalid container image reference: {image!r}")
    if not allow_unpinned:
        if "@sha256:" not in image and (":" not in image or image.endswith(":latest")):
            raise SandboxError(
                f"Container image must be pinned to an explicit version tag or @sha256 digest (got {image!r})"
            )
    return image


ALLOWED_SANDBOX_RUNTIMES: frozenset[str] = frozenset({"runc", "runsc", "kata-runtime"})


def build_docker_run_args(
    *,
    image: str,
    command: list[str],
    network: str = "none",
    limits: SandboxLimits | None = None,
    mounts: list[tuple[Path, str, bool]] | None = None,
    env: dict[str, str] | None = None,
    container_name: str | None = None,
    detach: bool = False,
    allow_unpinned: bool = False,
    interactive_stdin: bool = False,
    runtime: str | None = None,
) -> list[str]:
    """Construct hardened `docker run` argument vector (never invoked via a shell)."""
    lim = limits or SandboxLimits()
    _validate_image(image, allow_unpinned=allow_unpinned)

    if network != "none":
        _validate_identifier(network, "network")
    if runtime is not None and runtime not in ALLOWED_SANDBOX_RUNTIMES:
        raise SandboxError(f"Unsupported sandbox runtime: {runtime!r}")

    args: list[str] = ["docker", "run", "--rm"]
    if runtime is not None:
        args.extend(["--runtime", runtime])
    if detach:
        args.append("-d")
    if interactive_stdin:
        args.append("-i")
    if container_name:
        _validate_identifier(container_name, "container_name")
        args.extend(["--name", container_name])

    args.extend(
        [
            "--network",
            network,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--read-only",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,size={lim.tmpfs_size_mb}m",
            "--cpus",
            lim.cpus,
            "--memory",
            f"{lim.memory_mb}m",
            "--pids-limit",
            str(lim.pids_limit),
            "--user",
            lim.user,
        ]
    )

    for host_path, container_path, read_only in mounts or []:
        mode = "ro" if read_only else "rw"
        args.extend(["-v", f"{host_path.resolve()}:{container_path}:{mode}"])

    for k, v in (env or {}).items():
        if not re.match(r"^[A-Z0-9_]{1,64}$", k):
            raise SandboxError(f"Invalid environment variable name: {k!r}")
        args.extend(["-e", f"{k}={v}"])

    args.append(image)
    args.extend(command)
    return args


class SandboxBroker:
    """Manages hardened containers and zero-egress `--internal` Docker bridges."""

    def __init__(
        self,
        *,
        default_limits: SandboxLimits | None = None,
        vault: SecretsVault | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self._limits = default_limits or SandboxLimits()
        self._vault = vault
        self._redactor = redactor or Redactor(vault=vault)

    @staticmethod
    def is_docker_available() -> bool:
        try:
            proc = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            return proc.returncode == 0 and bool(proc.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            return False

    @staticmethod
    def image_exists(image: str) -> bool:
        _validate_image(image, allow_unpinned=True)
        proc = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.returncode == 0

    def create_internal_network(self, network_name: str) -> str:
        """Create a zero-egress `--internal` Docker bridge network."""
        _validate_identifier(network_name, "network_name")
        proc = subprocess.run(
            ["docker", "network", "create", "--driver", "bridge", "--internal", network_name],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise SandboxError(f"Failed to create --internal network {network_name}: {proc.stderr.strip()}")
        return network_name

    def remove_network(self, network_name: str) -> None:
        _validate_identifier(network_name, "network_name")
        subprocess.run(
            ["docker", "network", "rm", network_name],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def run_ephemeral(
        self,
        *,
        image: str,
        command: list[str],
        network: str = "none",
        limits: SandboxLimits | None = None,
        mounts: list[tuple[Path, str, bool]] | None = None,
        env: dict[str, str] | None = None,
        stdin_text: str | None = None,
        allow_unpinned: bool = False,
    ) -> ContainerResult:
        lim = limits or self._limits
        args = build_docker_run_args(
            image=image,
            command=command,
            network=network,
            limits=lim,
            mounts=mounts,
            env=env,
            interactive_stdin=stdin_text is not None,
            allow_unpinned=allow_unpinned,
        )
        try:
            proc = subprocess.run(
                args,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=lim.timeout_s,
                check=False,
            )
            return ContainerResult(
                returncode=proc.returncode,
                stdout=self._redactor.scrub_canaries(proc.stdout),
                stderr=self._redactor.scrub_canaries(proc.stderr),
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            return ContainerResult(
                returncode=124,
                stdout=self._redactor.scrub_canaries((exc.stdout or "") if isinstance(exc.stdout, str) else ""),
                stderr=self._redactor.scrub_canaries((exc.stderr or "") if isinstance(exc.stderr, str) else ""),
                timed_out=True,
            )

    def start_service(
        self,
        *,
        image: str,
        command: list[str],
        network: str,
        container_name: str,
        limits: SandboxLimits | None = None,
        mounts: list[tuple[Path, str, bool]] | None = None,
        env: dict[str, str] | None = None,
        allow_unpinned: bool = False,
    ) -> str:
        """Start a detached ephemeral container on a `--internal` network."""
        args = build_docker_run_args(
            image=image,
            command=command,
            network=network,
            limits=limits or self._limits,
            mounts=mounts,
            env=env,
            container_name=container_name,
            detach=True,
            allow_unpinned=allow_unpinned,
        )
        proc = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode != 0:
            raise SandboxError(f"Failed to start container {container_name}: {proc.stderr.strip()}")
        return container_name

    def stop_container(self, container_name: str) -> None:
        _validate_identifier(container_name, "container_name")
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def gateway_http_request(
        self,
        *,
        image: str,
        network: str,
        gateway_script_path: Path,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        identity_secret_ref: str | None = None,
        timeout_s: int = 15,
    ) -> GatewayHttpResponse:
        """Execute a structured HTTP request inside an isolated container on `--internal` bridge.

        Credentials referenced by `identity_secret_ref` are resolved from `SecretsVault` and passed
        only via stdin JSON (never CLI args), and the response is scrubbed before returning.
        """
        req_headers = dict(headers or {})
        if identity_secret_ref:
            if self._vault is None:
                raise SandboxError("SecretsVault is required when identity_secret_ref is specified")
            token = self._vault.resolve_for_sink(
                identity_secret_ref,
                sink_url=url,
                actor="sandbox.gateway_http",
            )
            req_headers["Authorization"] = f"Bearer {token}"

        payload = json.dumps(
            {
                "method": method.upper(),
                "url": url,
                "headers": req_headers,
                "body": body,
                "timeout_s": timeout_s,
            }
        )
        result = self.run_ephemeral(
            image=image,
            command=["python3", "/gateway/client.py"],
            network=network,
            mounts=[(gateway_script_path.parent, "/gateway", True)],
            stdin_text=payload,
            limits=SandboxLimits(timeout_s=timeout_s + 5),
        )
        if result.returncode != 0:
            raise SandboxError(f"gateway-http failed (rc={result.returncode}): {result.stderr}")
        parsed: dict[str, Any] = json.loads(result.stdout)
        return GatewayHttpResponse(
            status=int(parsed["status"]),
            headers={str(k): self._redactor.scrub_canaries(str(v)) for k, v in parsed.get("headers", {}).items()},
            body=self._redactor.scrub_canaries(str(parsed.get("body", ""))),
        )
