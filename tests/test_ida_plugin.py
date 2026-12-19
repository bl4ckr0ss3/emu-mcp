"""IDA plugin protocol helpers with a mocked IDA backend."""

from __future__ import annotations

from typing import Any

import emu_mcp_ida
import emu_mcp_protocol as protocol
from emu_mcp.engine import Engine
from emu_mcp.http_bridge import IdaBridge
from emu_mcp.manager import SessionManager
from tests.helpers import x64_xor_decryptor, xor_bytes


class FakeIda:
    def __init__(self) -> None:
        self.comments: dict[int, str] = {}
        self.names: dict[int, str] = {}
        self.messages: list[str] = []
        self._cursor = 0x10000000
        plain = b"HELLO_EMU_MCP"
        self.code = x64_xor_decryptor(0x10001000, len(plain), 0x5A)
        self.data = xor_bytes(plain, 0x5A)

    def imagebase(self) -> int:
        return 0x10000000

    def cursor(self) -> int:
        return self._cursor

    def architecture(self) -> str:
        return protocol.normalize_arch("metapc", 64)

    def function_bounds(self, ea: int) -> tuple[int, int] | None:
        return 0x10000000, 0x10000000 + len(self.code)

    def segments(self) -> list[dict[str, Any]]:
        return [
            {"name": ".text", "start": 0x10000000, "end": 0x10000000 + len(self.code), "perm": "rx"},
            {"name": ".data", "start": 0x10001000, "end": 0x10001000 + len(self.data), "perm": "rw"},
        ]

    def get_bytes(self, ea: int, size: int) -> bytes:
        if ea == 0x10000000:
            return self.code[:size]
        if ea == 0x10001000:
            return self.data[:size]
        return b"\x00" * size

    def set_comment(self, ea: int, text: str, repeatable: bool = True) -> None:
        self.comments[ea] = text

    def set_name(self, ea: int, name: str) -> None:
        self.names[ea] = name

    def message(self, text: str) -> None:
        self.messages.append(text)

    def input_path(self) -> str:
        return "sample.bin"


def test_normalize_arch_and_payload() -> None:
    assert protocol.normalize_arch("metapc", 64) == "x64"
    assert protocol.normalize_arch("ARM", 32) == "arm"
    assert protocol.normalize_arch("aarch64", 64) == "arm64"
    backend = FakeIda()
    payload = protocol.build_sync_payload(backend)
    assert payload["arch"] == "x64"
    assert len(payload["segments"]) == 2
    assert payload["segments"][0]["bytes_hex"] == backend.code.hex()
    assert payload["start_ea"] == "0x10000000"
    assert payload["path"] == "sample.bin"
    cursor_payload = protocol.build_emulate_cursor_payload(backend, "emu-1")
    assert cursor_payload["session_id"] == "emu-1"
    assert cursor_payload["start_ea"] == "0x10000000"


def test_plugin_sync_emulate_writeback_against_bridge() -> None:
    engine = Engine(SessionManager())
    bridge = IdaBridge(engine=engine, host="127.0.0.1", port=0)
    bridge.start(background=True)
    backend = FakeIda()
    client = protocol.BridgeClient(bridge.url)
    try:
        health = client.health()
        assert health["ok"] is True
        synced = protocol.sync_idb(backend, client)
        sid = synced["session_id"]
        start, end = backend.function_bounds(backend.cursor()) or (backend.cursor(), None)
        result = protocol.emulate_range(backend, client, sid, start, end, max_instructions=10000)
        assert result["ok"] is True
        assert any("HELLO_EMU_MCP" in text for text in backend.comments.values())
        assert backend.names
        assert backend.messages
        cursor_backend = FakeIda()
        synced = protocol.sync_idb(cursor_backend, client)
        cursor_result = protocol.emulate_cursor(
            cursor_backend,
            client,
            synced["session_id"],
            max_instructions=10000,
        )
        annotations = protocol.annotation_payload(cursor_result)
        assert annotations["comments"]
        assert annotations["decrypted_strings"]
        assert annotations["tenet_trace_path"]
        assert any("HELLO_EMU_MCP" in item["text"] for item in annotations["comments"])
    finally:
        bridge.stop()
        engine.manager.close_all()


def test_plugin_module_exports_entry() -> None:
    plugin = emu_mcp_ida.PLUGIN_ENTRY()
    assert plugin.wanted_name == "emu-mcp"
    applied = protocol.apply_writeback(
        FakeIda(),
        {
            "comments": [{"address": "0x10001000", "comment": "emu-mcp: ascii 'HELLO'", "repeatable": True}],
            "names": [{"address": "0x10001000", "name": "str_HELLO"}],
            "strings": [{"value": "HELLO"}],
        },
    )
    assert applied["comments"] == 1
    assert applied["names"] == 1
    backend = FakeIda()
    applied_new = protocol.apply_writeback(
        backend,
        {
            "comments": [{"ea": "0x10001000", "text": "emu-mcp: decrypted", "repeatable": True}],
            "names": [{"ea": "0x10001000", "name": "str_DECRYPTED"}],
            "decrypted_strings": [{"value": "DECRYPTED"}],
        },
    )
    assert applied_new["comments"] == 1
    assert backend.comments[0x10001000] == "emu-mcp: decrypted"
