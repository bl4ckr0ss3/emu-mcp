"""End-to-end MCP tool calls over in-memory, stdio, and Streamable HTTP transports."""

from __future__ import annotations

import asyncio
import json
import signal
import subprocess
import sys
import time
from typing import Any

from mcp import Client, StdioServerParameters

from emu_mcp.engine import Engine
from emu_mcp.manager import SessionManager
from emu_mcp.mcp_server import build_mcp_server
from tests.helpers import x64_xor_decryptor, xor_bytes

REQUIRED_TOOLS = {
    "create_session",
    "list_sessions",
    "close_session",
    "list_symbols",
    "list_imports",
    "emulate_until",
    "step",
    "set_breakpoint",
    "remove_breakpoint",
    "list_breakpoints",
    "read_registers",
    "write_registers",
    "read_memory",
    "write_memory",
    "map_memory",
    "list_memory_regions",
    "search_memory",
    "extract_strings",
    "snapshot_create",
    "snapshot_restore",
    "snapshot_list",
    "diff_state",
    "stub_api",
    "get_api_log",
    "trace_start",
    "trace_stop",
    "trace_summary",
    "export_tenet",
}


def _payload(result: Any) -> dict[str, Any]:
    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        text = ""
        if result.content:
            text = getattr(result.content[0], "text", str(result.content[0]))
        raise AssertionError(f"MCP tool error: {text}")
    structured = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        if "result" in structured and isinstance(structured["result"], dict) and len(structured) == 1:
            return structured["result"]
        return structured
    if result.content:
        text = getattr(result.content[0], "text", None)
        if text:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
    raise AssertionError(f"Unable to parse MCP result: {result!r}")


def test_mcp_tools_in_memory() -> None:
    engine = Engine(SessionManager())
    server = build_mcp_server(engine)

    async def _run() -> None:
        async with Client(server, raise_exceptions=True) as client:
            listed = await client.list_tools()
            names = {tool.name for tool in listed.tools}
            missing = REQUIRED_TOOLS - names
            assert not missing, missing

            created = _payload(
                await client.call_tool(
                    "create_session",
                    {
                        "shellcode_hex": x64_xor_decryptor(0x10001000, 13, 0x5A).hex(),
                        "arch": "x64",
                        "base": "0x10000000",
                        "kind": "shellcode",
                    },
                )
            )
            sid = created["session_id"]
            cipher = xor_bytes(b"HELLO_EMU_MCP", 0x5A)
            await client.call_tool("write_memory", {"session_id": sid, "address": "0x10001000", "data_hex": cipher.hex()})
            snap = _payload(await client.call_tool("snapshot_create", {"session_id": sid}))
            end = 0x10000000 + len(x64_xor_decryptor(0x10001000, 13, 0x5A))
            emu = _payload(
                await client.call_tool(
                    "emulate_until",
                    {"session_id": sid, "start": "0x10000000", "end": hex(end), "max_instructions": 10000},
                )
            )
            assert emu["stop_reason"] == "until"
            diff = _payload(await client.call_tool("diff_state", {"session_id": sid, "snapshot_id": snap["snapshot_id"]}))
            assert diff["memory"]
            strings = _payload(await client.call_tool("extract_strings", {"session_id": sid, "min_length": 8}))
            assert any(item["value"] == "HELLO_EMU_MCP" for item in strings["strings"])
            sessions = _payload(await client.call_tool("list_sessions", {}))
            assert sessions["sessions"]
            await client.call_tool("close_session", {"session_id": sid})

    asyncio.run(_run())


def test_mcp_stdio_transport() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "emu_mcp", "--transport", "stdio", "--no-ida-bridge", "--log-level", "ERROR"],
        env={"PYTHONPATH": "src"},
    )

    async def _run() -> None:
        async with Client(params) as client:
            listed = await client.list_tools()
            names = {tool.name for tool in listed.tools}
            assert "create_session" in names
            created = _payload(
                await client.call_tool(
                    "create_session",
                    {"shellcode_hex": "48c7c00100000090", "arch": "x64", "kind": "shellcode"},
                )
            )
            sid = created["session_id"]
            stepped = _payload(await client.call_tool("step", {"session_id": sid, "count": 1}))
            assert stepped["steps"]
            await client.call_tool("close_session", {"session_id": sid})

    asyncio.run(_run())


def test_mcp_streamable_http_transport() -> None:
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "emu_mcp",
            "--transport",
            "streamable-http",
            "--host",
            "127.0.0.1",
            "--port",
            "8766",
            "--no-ida-bridge",
            "--log-level",
            "ERROR",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.time() + 10
        last_error: Exception | None = None
        while time.time() < deadline:
            try:

                async def _run() -> None:
                    async with Client("http://127.0.0.1:8766/mcp") as client:
                        listed = await client.list_tools()
                        names = {tool.name for tool in listed.tools}
                        assert "create_session" in names
                        created = _payload(
                            await client.call_tool(
                                "create_session",
                                {"shellcode_hex": "90", "arch": "x64", "kind": "shellcode"},
                            )
                        )
                        assert created["session_id"]

                asyncio.run(_run())
                last_error = None
                break
            except Exception as exc:  # server may still be binding
                last_error = exc
                time.sleep(0.2)
        if last_error is not None:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise AssertionError(f"Streamable HTTP MCP failed: {last_error}\n{stderr}")
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
