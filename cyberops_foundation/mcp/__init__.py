"""S1-D Governed MCP integration — typed tools, no authz bypass."""

from .protocol import MCP_PROTOCOL_VERSION, JsonRpcError
from .server import FoundationMcpServer
from .schemas import TOOL_SPECS, list_tool_names

__all__ = [
    "FoundationMcpServer",
    "JsonRpcError",
    "MCP_PROTOCOL_VERSION",
    "TOOL_SPECS",
    "list_tool_names",
]
