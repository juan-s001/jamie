"""Thin stdlib HTTP ModelRouter (zero auto-redirects, OpenAI-compat/Anthropic/Gemini, cost tracking)."""

from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import Field

from jamie.core.blackboard import Blackboard
from jamie.core.schemas import EventType, StrictModel
from jamie.models.redactor import Redactor

_LOCALHOST_NAMES: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


class ModelConfigError(ValueError):
    """Raised when models.yaml configuration violates security or schema rules."""


class CostRate(StrictModel):
    input: float = Field(default=0.0, ge=0.0)
    output: float = Field(default=0.0, ge=0.0)


class TimeoutConfig(StrictModel):
    connect: int = Field(default=5, ge=1, le=60)
    read: int = Field(default=180, ge=5, le=600)


class ModelProfile(StrictModel):
    adapter: str = Field(pattern=r"^(openai_compat|anthropic|gemini)$")
    base_url: str = Field(min_length=1, max_length=512)
    model: str = Field(min_length=1, max_length=256)
    api_key_env: str | None = None
    local: bool = False
    constrained_decoding: str = Field(default="json_schema", pattern=r"^(json_schema|tool_schema|none)$")
    cost_per_1m_usd: CostRate = Field(default_factory=CostRate)
    timeout_s: TimeoutConfig = Field(default_factory=TimeoutConfig)


class ModelsConfig(StrictModel):
    version: str = Field(pattern=r"^1\.0$")
    profiles: dict[str, ModelProfile]


class ModelCallResult(StrictModel):
    profile_name: str
    model: str
    content: str
    parsed_json: dict[str, Any] | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip automatic 3xx redirects to prevent API-key leakage and host-allowlist bypass (§6.1)."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Blocked HTTP redirect ({code}) to {newurl}",
            headers,
            fp,
        )


def _validate_endpoint_url(base_url: str, *, is_local: bool) -> str:
    from jamie.policy.egress import EgressBlockedError, is_blocked_ip, normalize_hostname

    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ModelConfigError(f"Invalid model base_url: {base_url!r}")
    try:
        host = normalize_hostname(parsed.hostname)
    except EgressBlockedError as exc:
        raise ModelConfigError(str(exc)) from exc

    if parsed.scheme != "https" and host not in _LOCALHOST_NAMES:
        raise ModelConfigError(
            f"Non-localhost model endpoint must use https:// (got {base_url!r})"
        )
    if is_local and host not in _LOCALHOST_NAMES:
        raise ModelConfigError(
            f"Profile marked local=true must point to localhost (got {base_url!r})"
        )
    if not is_local and host not in _LOCALHOST_NAMES:
        blocked = False
        try:
            blocked = is_blocked_ip(host, allow_loopback=False)
        except ValueError:
            blocked = False
        if blocked:
            raise ModelConfigError(f"Model endpoint IP {host!r} is blocked by egress policy")
    return base_url.rstrip("/")


def load_models_config(path: Path) -> ModelsConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ModelConfigError("models.yaml must parse to a YAML mapping")
    return ModelsConfig.model_validate(raw)


class ModelRouter:
    """Model-agnostic stdlib HTTP router with irreversible redaction and cost tracking."""

    def __init__(
        self,
        config: ModelsConfig,
        *,
        mission_id: str = "local",
        redactor: Redactor | None = None,
        vault: Any | None = None,
        blackboard: Blackboard | None = None,
    ) -> None:
        self._config = config
        self._mission_id = mission_id
        self._redactor = redactor or Redactor(vault=vault)
        self._bb = blackboard
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def get_profile(self, profile_name: str) -> ModelProfile:
        if profile_name not in self._config.profiles:
            raise ModelConfigError(f"Unknown model profile: {profile_name!r}")
        return self._config.profiles[profile_name]

    def complete_sync(
        self,
        *,
        profile_name: str,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any] | None = None,
        actor: str = "agent",
        finding_id: str | None = None,
    ) -> ModelCallResult:
        """Synchronously invoke a configured model profile with redaction and audit logging."""
        profile = self.get_profile(profile_name)
        base_url = _validate_endpoint_url(profile.base_url, is_local=profile.local)

        # Always scrub oracle canaries; additionally redact secrets/internal hosts for non-local calls
        if profile.local:
            clean_sys = self._redactor.scrub_canaries(system_prompt)
            clean_user = self._redactor.scrub_canaries(user_prompt)
        else:
            clean_sys = self._redactor.redact_for_cloud(system_prompt)
            clean_user = self._redactor.redact_for_cloud(user_prompt)

        api_key = os.environ.get(profile.api_key_env, "") if profile.api_key_env else ""
        if profile.api_key_env and not api_key and not profile.local:
            raise ModelConfigError(f"Missing required API key env var: {profile.api_key_env}")

        if profile.adapter == "openai_compat":
            content, in_tok, out_tok = self._call_openai_compat(
                base_url, profile, api_key, clean_sys, clean_user, response_schema
            )
        elif profile.adapter == "anthropic":
            content, in_tok, out_tok = self._call_anthropic(
                base_url, profile, api_key, clean_sys, clean_user
            )
        elif profile.adapter == "gemini":
            content, in_tok, out_tok = self._call_gemini(
                base_url, profile, api_key, clean_sys, clean_user, response_schema
            )
        else:
            raise ModelConfigError(f"Unsupported adapter: {profile.adapter!r}")

        cost_usd = round(
            (in_tok / 1_000_000.0) * profile.cost_per_1m_usd.input
            + (out_tok / 1_000_000.0) * profile.cost_per_1m_usd.output,
            6,
        )

        parsed_json: dict[str, Any] | None = None
        if response_schema is not None:
            try:
                loaded = json.loads(content)
                if isinstance(loaded, dict):
                    parsed_json = loaded
            except json.JSONDecodeError:
                parsed_json = None

        if self._bb is not None:
            self._bb.append_event(
                mission_id=self._mission_id,
                actor=actor,
                event_type=EventType.LLM_CALL_LOGGED,
                payload={
                    "profile": profile_name,
                    "model": profile.model,
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "total_tokens": in_tok + out_tok,
                    "cost_usd": cost_usd,
                },
                finding_id=finding_id,
            )

        return ModelCallResult(
            profile_name=profile_name,
            model=profile.model,
            content=content,
            parsed_json=parsed_json,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost_usd,
        )

    async def complete(
        self,
        *,
        profile_name: str,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any] | None = None,
        actor: str = "agent",
        finding_id: str | None = None,
    ) -> ModelCallResult:
        return await asyncio.to_thread(
            self.complete_sync,
            profile_name=profile_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=response_schema,
            actor=actor,
            finding_id=finding_id,
        )

    def probe_profile(self, profile_name: str) -> tuple[bool, str]:
        """Startup capability probe used by `jamie doctor` (§6.1)."""
        schema = {
            "type": "object",
            "properties": {"ok": {"type": "boolean"}},
            "required": ["ok"],
            "additionalProperties": False,
        }
        try:
            res = self.complete_sync(
                profile_name=profile_name,
                system_prompt="Respond strictly with JSON matching the schema.",
                user_prompt='Return {"ok": true}',
                response_schema=schema,
                actor="jamie_doctor",
            )
            if isinstance(res.parsed_json, dict) and res.parsed_json.get("ok") is True:
                return True, f"{profile_name} ({res.model}) passed structured JSON probe"
            return False, f"{profile_name} returned unexpected payload: {res.content[:120]}"
        except Exception as exc:
            return False, f"{profile_name} probe failed: {exc}"

    def _post_json(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        timeout_s: int,
        *,
        max_retries: int = 2,
    ) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json", **headers},
                method="POST",
            )
            try:
                with self._opener.open(req, timeout=timeout_s) as resp:
                    raw = resp.read().decode("utf-8")
                return json.loads(raw)
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if 500 <= exc.code < 600 and attempt < max_retries:
                    time.sleep(0.05 * (2**attempt))
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def _call_openai_compat(
        self,
        base_url: str,
        profile: ModelProfile,
        api_key: str,
        sys_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any] | None,
    ) -> tuple[str, int, int]:
        payload: dict[str, Any] = {
            "model": profile.model,
            "messages": [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0,
        }
        if response_schema is not None and profile.constrained_decoding == "json_schema":
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "jamie_output", "strict": True, "schema": response_schema},
            }
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        data = self._post_json(f"{base_url}/chat/completions", payload, headers, profile.timeout_s.read)
        content = data["choices"][0]["message"]["content"]
        usage = data.get("usage", {})
        return content, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0))

    def _call_anthropic(
        self,
        base_url: str,
        profile: ModelProfile,
        api_key: str,
        sys_prompt: str,
        user_prompt: str,
    ) -> tuple[str, int, int]:
        payload = {
            "model": profile.model,
            "max_tokens": 4096,
            "system": sys_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01"}
        data = self._post_json(f"{base_url}/v1/messages", payload, headers, profile.timeout_s.read)
        text_parts = [blk.get("text", "") for blk in data.get("content", []) if blk.get("type") == "text"]
        usage = data.get("usage", {})
        return "".join(text_parts), int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))

    def _call_gemini(
        self,
        base_url: str,
        profile: ModelProfile,
        api_key: str,
        sys_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any] | None,
    ) -> tuple[str, int, int]:
        gen_cfg: dict[str, Any] = {"temperature": 0}
        if response_schema is not None and profile.constrained_decoding == "json_schema":
            gen_cfg["responseMimeType"] = "application/json"
            gen_cfg["responseSchema"] = response_schema
        payload = {
            "system_instruction": {"parts": [{"text": sys_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": gen_cfg,
        }
        headers = {"x-goog-api-key": api_key} if api_key else {}
        url = f"{base_url}/v1beta/models/{profile.model}:generateContent"
        data = self._post_json(url, payload, headers, profile.timeout_s.read)
        parts = data["candidates"][0]["content"]["parts"]
        text = "".join(p.get("text", "") for p in parts)
        usage = data.get("usageMetadata", {})
        return text, int(usage.get("promptTokenCount", 0)), int(usage.get("candidatesTokenCount", 0))
