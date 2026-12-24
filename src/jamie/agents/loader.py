"""Declarative YAML agent config loader (configs/core/*.yaml + opt-in configs/optional/*.yaml)."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import Field

from jamie.core.schemas import StrictModel


class AgentSpec(StrictModel):
    version: str = Field(pattern=r"^1\.0$")
    agent_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$")
    kind: str = Field(pattern=r"^(core|optional)$")
    advisory_only: bool = False
    model_profile: str = Field(min_length=1, max_length=64)
    wakes_on: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    max_turns: int = Field(default=12, ge=1, le=50)
    description: str = Field(default="", max_length=512)


def load_agent_specs(
    configs_dir: Path,
    *,
    enabled_optional: list[str] | None = None,
) -> dict[str, AgentSpec]:
    """Load all core agents plus explicitly enabled optional agents from configs/core and configs/optional."""
    specs: dict[str, AgentSpec] = {}
    core_dir = configs_dir / "core"
    if core_dir.is_dir():
        for yaml_file in sorted(core_dir.glob("*.yaml")):
            raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            spec = AgentSpec.model_validate(raw)
            if spec.kind != "core":
                raise ValueError(f"{yaml_file} in configs/core must have kind='core'")
            specs[spec.agent_id] = spec

    enabled = set(enabled_optional or [])
    opt_dir = configs_dir / "optional"
    if opt_dir.is_dir() and enabled:
        for yaml_file in sorted(opt_dir.glob("*.yaml")):
            raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            spec = AgentSpec.model_validate(raw)
            if spec.kind != "optional":
                raise ValueError(f"{yaml_file} in configs/optional must have kind='optional'")
            if spec.agent_id in enabled:
                specs[spec.agent_id] = spec

    unknown = enabled - set(specs.keys())
    if unknown:
        raise ValueError(f"Unknown optional agent(s) requested: {sorted(unknown)}")

    return specs
