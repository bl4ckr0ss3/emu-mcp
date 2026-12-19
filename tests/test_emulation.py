"""Core execution, breakpoints, stepping, and memory tools."""

from __future__ import annotations

BASE = 0x10000000


def test_step_and_breakpoint(engine) -> None:
    # mov rax, 1; mov rbx, 2; nop
    code = bytes.fromhex("48c7c001000000 48c7c302000000 90")
    info = engine.create_session(shellcode_hex=code.hex(), arch="x64", base=hex(BASE), kind="shellcode")
    sid = info["session_id"]
    stepped = engine.step(session_id=sid, count=1)
    assert stepped["steps"][0]["mnemonic"] == "mov"
    regs = engine.read_registers(sid, names=["rax", "rip"])["registers"]
    assert regs["rax"] == "0x1"
    bp = BASE + 7 + 7
    engine.set_breakpoint(hex(bp), session_id=sid)
    listed = engine.list_breakpoints(sid)
    assert hex(bp) in listed["breakpoints"]
    result = engine.emulate_until(session_id=sid, max_instructions=50)
    assert result["stop_reason"] == "breakpoint"
    assert result["pc"] == hex(bp)
    engine.remove_breakpoint(hex(bp), session_id=sid)
    regions = engine.list_memory_regions(sid)
    kinds = {item["kind"] for item in regions["regions"]}
    assert "stack" in kinds
    assert "heap" in kinds
    utf = "WIDE".encode("utf-16le")
    engine.write_memory(0x10004000, utf.hex(), session_id=sid)
    hits = engine.search_memory(session_id=sid, utf16="WIDE")
    assert hits["count"] >= 1
    strings = engine.extract_strings(session_id=sid, min_length=4, encodings=["utf-16le"])
    assert any(item["value"] == "WIDE" for item in strings["strings"])
