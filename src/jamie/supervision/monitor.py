"""Structured context compaction and loop-breaking Execution Monitor (§6.4)."""

from __future__ import annotations

from dataclasses import dataclass, field

from jamie.core.artifacts import ArtifactStore


@dataclass
class Message:
    role: str
    content: str
    tool_name: str | None = None


def compact_context(
    messages: list[Message],
    artifact_store: ArtifactStore,
    *,
    max_single_output_bytes: int = 8192,
    keep_recent: int = 6,
) -> list[Message]:
    """Spill oversized tool outputs to ArtifactStore by SHA-256 ID and preserve recent pairs (§6.4)."""
    spilled: list[Message] = []
    for msg in messages:
        encoded = msg.content.encode("utf-8")
        if len(encoded) > max_single_output_bytes:
            digest = artifact_store.put_bytes(encoded)
            preview = msg.content[:512]
            spilled.append(
                Message(
                    role=msg.role,
                    tool_name=msg.tool_name,
                    content=f"{preview}\n... [TRUNCATED {len(encoded)} bytes -> artifact:{digest}]",
                )
            )
        else:
            spilled.append(msg)

    if len(spilled) <= keep_recent:
        return spilled

    older = spilled[:-keep_recent]
    recent = spilled[-keep_recent:]
    summary_lines = [
        f"- {m.role}" + (f"({m.tool_name})" if m.tool_name else "") + f": {m.content[:120].splitlines()[0]}"
        for m in older
    ]
    summary_msg = Message(
        role="system",
        content="[COMPACTED HISTORY]\n" + "\n".join(summary_lines),
    )
    return [summary_msg, *recent]


@dataclass
class ExecutionMonitor:
    """Detects lack of Blackboard progress / repeated tool loops and signals Mentor or CP-6 (§6.4)."""

    same_tool_limit: int = 10
    total_tool_limit: int = 30
    _tool_counts: dict[str, int] = field(default_factory=dict)
    _total_calls: int = 0
    _last_blackboard_seq: int = 0
    _calls_since_progress: int = 0

    def record_tool_call(self, tool_name: str, *, blackboard_seq: int) -> tuple[bool, str]:
        """Record a tool call and return (intervention_needed, reason)."""
        self._total_calls += 1
        self._tool_counts[tool_name] = self._tool_counts.get(tool_name, 0) + 1

        if blackboard_seq > self._last_blackboard_seq:
            self._last_blackboard_seq = blackboard_seq
            self._calls_since_progress = 0
        else:
            self._calls_since_progress += 1

        if self._tool_counts[tool_name] >= self.same_tool_limit:
            return True, f"same_tool_limit reached for {tool_name!r} ({self._tool_counts[tool_name]})"
        if self._total_calls >= self.total_tool_limit:
            return True, f"total_tool_limit reached ({self._total_calls})"
        if self._calls_since_progress >= self.same_tool_limit:
            return True, f"no Blackboard progress for {self._calls_since_progress} tool calls"
        return False, "ok"
