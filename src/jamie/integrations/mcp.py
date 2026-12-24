"""Minimal stdlib bidirectional MCP JSON-RPC 2.0 bridge gated by PolicyEngine."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from jamie.policy.gateway import PolicyEngine, PolicyViolationError


class McpJsonRpcBridge:
    """Handles MCP JSON-RPC 2.0 `tools/list` and `tools/call` requests with PolicyEngine enforcement."""

    def __init__(self, policy: PolicyEngine) -> None:
        self._policy = policy
        self._handlers: dict[str, tuple[str, Callable[[dict[str, Any]], dict[str, Any]]]] = {}

    def register_tool(
        self,
        *,
        name: str,
        description: str,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        self._handlers[name] = (description, handler)

    def handle_request(self, request: dict[str, Any], *, agent_role: str) -> dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "tools/list":
            tools = [
                {"name": name, "description": desc}
                for name, (desc, _) in sorted(self._handlers.items())
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            if tool_name not in self._handlers:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }
            try:
                self._policy.authorize_tool_call(
                    agent_role=agent_role,
                    tool_name=tool_name,
                    target_url=arguments.get("target_url"),
                )
            except PolicyViolationError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32003, "message": str(exc)},
                }
            _, fn = self._handlers[tool_name]
            return {"jsonrpc": "2.0", "id": req_id, "result": fn(arguments)}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unsupported method: {method}"},
        }
