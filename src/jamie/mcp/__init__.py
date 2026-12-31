"""Pure-stdlib inbound Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for Jamie."""

from jamie.mcp.server import handle_request, run_stdio_server

__all__ = ["handle_request", "run_stdio_server"]
