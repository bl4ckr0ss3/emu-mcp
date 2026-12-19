"""emu-mcp: Unicorn Engine emulation and tracing MCP server."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from emu_mcp.engine import Engine
    from emu_mcp.manager import SessionManager

__all__ = ["Engine", "SessionManager", "__version__"]
__version__ = "0.2.0"
__author__ = "BLACKROSE"


def __getattr__(name: str) -> object:
    """Keep the public classes available without loading native modules on CLI startup."""
    if name == "Engine":
        from emu_mcp.engine import Engine

        return Engine
    if name == "SessionManager":
        from emu_mcp.manager import SessionManager

        return SessionManager
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
