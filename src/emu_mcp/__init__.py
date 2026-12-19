"""emu-mcp: Unicorn Engine emulation and tracing MCP server."""

from emu_mcp.engine import Engine
from emu_mcp.manager import SessionManager

__all__ = ["Engine", "SessionManager", "__version__"]
__version__ = "0.1.0"
__author__ = "BLACKROSE"
