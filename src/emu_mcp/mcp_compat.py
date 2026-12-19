"""Compatibility helpers for MCP Python SDK v1 (FastMCP) and v2 (MCPServer)."""

from __future__ import annotations

import inspect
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
    if transport_name == "stdio":
        server.run(transport=transport_name)
        return

    # Decide how to pass the bind address before starting the server. A
    # TypeError raised inside run() must propagate without a second launch.
    run = server.run
    try:
        signature = inspect.signature(run)
    except (TypeError, ValueError):
        signature = None  # Opaque callable: keep the direct SDK call.
    kwargs: dict[str, Any] = {"host": host, "port": port}
    try:
        if signature is not None:
            signature.bind_partial(**kwargs)
    except TypeError:
        settings = getattr(server, "settings", None)
        for name, value in kwargs.items():
            if hasattr(settings, name):
                setattr(settings, name, value)
        kwargs = {}
    run(transport=transport_name, **kwargs)
