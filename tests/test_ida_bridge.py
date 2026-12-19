"""IDA HTTP bridge sync, emulate, and write-back."""

from __future__ import annotations

import json
import urllib.request

from emu_mcp.engine import Engine
from emu_mcp.http_bridge import IdaBridge
from emu_mcp.manager import SessionManager
from tests.helpers import x64_xor_decryptor, xor_bytes


def _post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_ida_bridge_sync_emulate_writeback() -> None:
    engine = Engine(SessionManager())
    bridge = IdaBridge(engine=engine, host="127.0.0.1", port=0)
    bridge.start(background=True)
    try:
        health = _get(bridge.url + "/health")
        assert health["ok"] is True
        plain = b"HELLO_EMU_MCP"
        cipher = xor_bytes(plain, 0x5A)
        code = x64_xor_decryptor(0x10001000, len(plain), 0x5A)
        sync = _post(
            bridge.url + "/v1/ida/sync",
            {
                "arch": "x64",
                "image_base": "0x10000000",
                "cursor": "0x10000000",
                "entry": "0x10000000",
                "segments": [
                    {
                        "name": ".text",
                        "start": "0x10000000",
                        "size": len(code),
                        "perm": "rx",
                        "bytes_hex": code.hex(),
                    },
                    {
                        "name": ".data",
                        "start": "0x10001000",
                        "size": len(cipher),
                        "perm": "rw",
                        "bytes_hex": cipher.hex(),
                    },
                ],
            },
        )
        sid = sync["session_id"]
        end = 0x10000000 + len(code)
        result = _post(
            bridge.url + "/v1/ida/emulate",
            {"session_id": sid, "start": "0x10000000", "end": hex(end), "max_instructions": 10000},
        )
        assert result["ok"] is True
        strings = [item["value"] for item in result["writeback"]["strings"]]
        assert "HELLO_EMU_MCP" in strings
        assert result["writeback"]["comments"]
        rpc = _post(bridge.url + "/v1/rpc", {"method": "get_session_info", "params": {"session_id": sid}})
        assert rpc["session_id"] == sid
        sessions = _get(bridge.url + "/v1/sessions")
        assert sessions["sessions"]
    finally:
        bridge.stop()
        engine.manager.close_all()


def test_ida_bridge_sync_from_idb_and_emulate_cursor() -> None:
    engine = Engine(SessionManager())
    bridge = IdaBridge(engine=engine, host="127.0.0.1", port=0)
    bridge.start(background=True)
    try:
        plain = b"HELLO_EMU_MCP"
        cipher = xor_bytes(plain, 0x5A)
        code = x64_xor_decryptor(0x10001000, len(plain), 0x5A)
        sync = _post(
            bridge.url + "/ida/sync_from_idb",
            {
                "arch": "x64",
                "image_base": "0x10000000",
                "cursor": "0x10000000",
                "entry": "0x10000000",
                "start_ea": "0x10000000",
                "end_ea": hex(0x10000000 + len(code)),
                "path": "sample.bin",
                "registers": {"rax": "0x0"},
                "segments": [
                    {
                        "name": ".text",
                        "start": "0x10000000",
                        "size": len(code),
                        "perm": "rx",
                        "bytes_hex": code.hex(),
                    },
                    {
                        "name": ".data",
                        "start": "0x10001000",
                        "size": len(cipher),
                        "perm": "rw",
                        "bytes_hex": cipher.hex(),
                    },
                ],
            },
        )
        sid = sync["session_id"]
        assert sync["start_ea"] == "0x10000000"
        result = _post(
            bridge.url + "/ida/emulate_cursor",
            {
                "session_id": sid,
                "cursor": "0x10000000",
                "start_ea": "0x10000000",
                "end_ea": hex(0x10000000 + len(code)),
                "max_instructions": 10000,
            },
        )
        assert result["ok"] is True
        values = [item["value"] for item in result["decrypted_strings"]]
        assert "HELLO_EMU_MCP" in values
        assert result["comments"]
        assert all("ea" in item and "text" in item and "repeatable" in item for item in result["comments"])
        assert result["names"]
        assert result["tenet_trace_path"]
        assert result["emulation"]["stop_reason"] == "until"
    finally:
        bridge.stop()
        engine.manager.close_all()
