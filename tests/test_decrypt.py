"""XOR decryptors recovered through snapshot diffing and string extraction."""

from __future__ import annotations

from tests.helpers import arm64_xor_decryptor, x64_xor_decryptor, xor_bytes

PLAINTEXT = b"HELLO_EMU_MCP"
KEY = 0x5A
BASE = 0x10000000
BUF = 0x10001000


def test_x64_xor_decryptor_diff_and_strings(engine) -> None:
    cipher = xor_bytes(PLAINTEXT, KEY)
    code = x64_xor_decryptor(BUF, len(PLAINTEXT), KEY)
    info = engine.create_session(shellcode_hex=code.hex(), arch="x64", base=hex(BASE), kind="shellcode")
    sid = info["session_id"]
    engine.write_memory(BUF, cipher.hex(), session_id=sid)
    snap = engine.snapshot_create(sid)
    end = BASE + len(code)
    result = engine.emulate_until(session_id=sid, start=hex(BASE), end=hex(end), max_instructions=10_000)
    assert result["stop_reason"] == "until"
    diff = engine.diff_state(snap["snapshot_id"], session_id=sid)
    recovered = bytes.fromhex(
        next(item["after"] for item in diff["memory"] if int(item["address"], 16) == BUF)
    )
    assert recovered.startswith(PLAINTEXT)
    strings = engine.extract_strings(session_id=sid, min_length=4)
    values = {item["value"] for item in strings["strings"]}
    assert "HELLO_EMU_MCP" in values
    hits = engine.search_memory(session_id=sid, ascii="HELLO_EMU_MCP")
    assert hits["count"] >= 1


def test_arm64_xor_decryptor(engine) -> None:
    cipher = xor_bytes(PLAINTEXT, KEY)
    code = arm64_xor_decryptor()
    info = engine.create_session(shellcode_hex=code.hex(), arch="arm64", base=hex(BASE), kind="shellcode")
    sid = info["session_id"]
    engine.write_memory(BUF, cipher.hex(), session_id=sid)
    engine.write_registers({"x0": hex(BUF), "x1": hex(len(PLAINTEXT)), "x2": hex(KEY)}, session_id=sid)
    snap = engine.snapshot_create(sid)
    end = BASE + len(code)
    result = engine.emulate_until(session_id=sid, start=hex(BASE), end=hex(end), max_instructions=10_000)
    assert result["stop_reason"] in {"until", "max_instructions"}
    mem = engine.read_memory(BUF, len(PLAINTEXT), session_id=sid)
    assert bytes.fromhex(mem["hex"]) == PLAINTEXT
    diff = engine.diff_state(snap["snapshot_id"], session_id=sid)
    assert diff["memory"]
    strings = engine.extract_strings(session_id=sid, min_length=8)
    assert any(item["value"] == "HELLO_EMU_MCP" for item in strings["strings"])
