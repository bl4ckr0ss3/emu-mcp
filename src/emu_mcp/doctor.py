"""Offline installation checks that work even when runtime dependencies are missing."""

from __future__ import annotations

import asyncio
import json
import platform
import sys
from contextlib import redirect_stdout
from importlib import import_module, metadata
from time import perf_counter

from emu_mcp import __version__
from emu_mcp.client_config import stdio_args

STDIO_TIMEOUT = 30


def _check_mcp_server() -> None:
    """Check the two supported SDK entry points without constructing a server."""
    if hasattr(import_module("mcp.server"), "MCPServer"):
        return
    if not hasattr(import_module("mcp.server.fastmcp"), "FastMCP"):
        raise ImportError("MCPServer and FastMCP are both unavailable")


def _check_dependency(name: str) -> dict[str, str | None]:
    version = None
    try:
        version = metadata.version(name)
        if not version:
            raise ValueError("missing package version")
        # Native libraries can fail to load even when package metadata is present.
        if name == "mcp":
            _check_mcp_server()
        else:
            import_module(name)
    except metadata.PackageNotFoundError as exc:
        return {"version": version, "error": str(exc)}
    except Exception as exc:
        # A broken package should not prevent checks of the other dependencies.
        return {"version": version, "error": f"{type(exc).__name__}: {exc}"}
    return {"version": version, "error": None}


async def _ping_stdio() -> dict[str, str]:
    from mcp.client.session import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    params = StdioServerParameters(command=sys.executable, args=stdio_args())
    async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as client:
        # Both SDK generations expose the same wire names through Pydantic aliases.
        info = (await client.initialize()).model_dump(by_alias=True)
        await client.send_ping()
    server = info["serverInfo"]
    if server["name"] != "emu-mcp":
        raise ValueError(f"Unexpected server {server['name']!r}")
    return {"server": server["name"], "version": server["version"], "protocol": info["protocolVersion"]}


def _check_stdio() -> dict[str, object]:
    start = perf_counter()
    try:
        info = asyncio.run(asyncio.wait_for(_ping_stdio(), timeout=STDIO_TIMEOUT))
    except asyncio.TimeoutError:
        return {"ok": False, "error": f"Local stdio check timed out after {STDIO_TIMEOUT}s"}
    except Exception as exc:
        # The SDK wraps transport errors in one or more task groups.
        while len(getattr(exc, "exceptions", ())) == 1:
            exc = exc.exceptions[0]
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": True, **info, "duration_ms": round((perf_counter() - start) * 1000, 1)}


def run_doctor(output: str, *, check_stdio: bool = False) -> int:
    # Keep import-time messages out of machine-readable output.
    with redirect_stdout(sys.stderr):
        checks = {name: _check_dependency(name) for name in ("unicorn", "capstone", "lief", "mcp")}
        ok = all(check["error"] is None for check in checks.values())
        stdio = None
        if check_stdio:
            if ok:
                stdio = _check_stdio()
                ok = bool(stdio["ok"])
            else:
                stdio = {"ok": False, "skipped": True, "error": "Fix the dependency errors first"}
    python = platform.python_version()
    if output == "json":
        report = {"ok": ok, "version": __version__, "python": python, "dependencies": checks}
        if stdio is not None:
            report["stdio"] = stdio
        print(json.dumps(report))
    else:
        print(f"emu-mcp {__version__}  Python {python}")
        for name, check in checks.items():
            label = f"{name} {check['version']}" if check["version"] else name
            print(f"[FAIL] {label}: {check['error']}" if check["error"] else f"[OK] {label}")
        if stdio is not None:
            if stdio["ok"]:
                print(f"[OK] stdio {stdio['server']} {stdio['version']} (MCP {stdio['protocol']}, {stdio['duration_ms']} ms)")
            else:
                status = "SKIP" if stdio.get("skipped") else "FAIL"
                print(f"[{status}] stdio: {stdio['error']}")
    return 0 if ok else 1
