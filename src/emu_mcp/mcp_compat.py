"""Compatibility helpers for MCP Python SDK v1 (FastMCP) and v2 (MCPServer)."""

from __future__ import annotations

from typing import Any


def create_mcp_server(name: str, instructions: str, version: str) -> Any:
    try:
        from mcp.server import MCPServer

        return MCPServer(name, instructions=instructions, version=version, log_level="WARNING")
    except Exception:
        from mcp.server.fastmcp import FastMCP

        try:
            return FastMCP(name, instructions=instructions)
        except TypeError:
            return FastMCP(name)


def tool_error_class() -> type[Exception]:
    for module_name in (
        "mcp.server.mcpserver.exceptions",
        "mcp.server.fastmcp.exceptions",
        "mcp.server.fastmcp",
    ):
        try:
            module = __import__(module_name, fromlist=["ToolError"])
            cls = getattr(module, "ToolError", None)
            if isinstance(cls, type) and issubclass(cls, Exception):
                return cls
        except Exception:
            continue
    return RuntimeError


def run_mcp_server(server: Any, transport: str, host: str, port: int) -> None:
    transport_name = {
        "http": "streamable-http",
        "streamable_http": "streamable-http",
        "streamable-http": "streamable-http",
        "sse": "sse",
        "stdio": "stdio",
    }.get(transport, transport)
    kwargs: dict[str, Any] = {}
    if transport_name != "stdio":
        kwargs.update(host=host, port=port)
    try:
        server.run(transport=transport_name, **kwargs)
        return
    except TypeError:
        settings = getattr(server, "settings", None)
        if settings is not None and transport_name != "stdio":
            if hasattr(settings, "host"):
                settings.host = host
            if hasattr(settings, "port"):
                settings.port = port
        server.run(transport=transport_name)
