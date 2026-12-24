"""External service integrations (ARTEXAdapter over AGPL boundary, bidirectional MCP bridge)."""

from jamie.integrations.artex import ARTEXAdapter, ArtexConfig
from jamie.integrations.mcp import McpJsonRpcBridge

__all__ = ["ARTEXAdapter", "ArtexConfig", "McpJsonRpcBridge"]
