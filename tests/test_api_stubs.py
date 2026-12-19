"""API stubbing, heap allocation, and call logging."""

from __future__ import annotations

from tests.helpers import x64_malloc_memcpy, x64_virtualalloc_memcpy

BASE = 0x10000000
SRC = 0x10002000
PAYLOAD = b"STUBBED!"


def test_malloc_memcpy_api_log(engine) -> None:
    info = engine.create_session(shellcode_hex="90", arch="x64", base=hex(BASE), kind="shellcode")
    sid = info["session_id"]
    malloc = engine.stub_api("malloc", session_id=sid, argc=1)
    memcpy = engine.stub_api("memcpy", session_id=sid, argc=3)
    assert engine.stub_api("malloc", session_id=sid)["address"] == malloc["address"]
    code = x64_malloc_memcpy(int(malloc["address"], 16), int(memcpy["address"], 16), SRC, len(PAYLOAD))
    engine.write_memory(BASE, code.hex(), session_id=sid)
    engine.write_memory(SRC, PAYLOAD.hex(), session_id=sid)
    end = BASE + len(code)
    result = engine.emulate_until(session_id=sid, start=hex(BASE), end=hex(end), max_instructions=1000)
    assert result["stop_reason"] == "until"
    log = engine.get_api_log(sid)
    names = [call["name"] for call in log["calls"]]
    assert names == ["malloc", "memcpy"]
    dest = int(log["calls"][0]["return_value"], 16)
    assert dest != 0
    copied = engine.read_memory(dest, len(PAYLOAD), session_id=sid)
    assert bytes.fromhex(copied["hex"]) == PAYLOAD
    assert int(log["calls"][1]["args"][0], 16) == dest
    assert int(log["calls"][1]["return_value"], 16) == dest


def test_virtualalloc_memcpy_win64(engine) -> None:
    info = engine.create_session(
        shellcode_hex="90",
        arch="x64",
        base=hex(BASE),
        os="windows",
        abi="win64",
        kind="shellcode",
    )
    sid = info["session_id"]
    va = engine.stub_api("VirtualAlloc", session_id=sid, argc=4)
    memcpy = engine.stub_api("memcpy", session_id=sid, argc=3)
    code = x64_virtualalloc_memcpy(int(va["address"], 16), int(memcpy["address"], 16), SRC, len(PAYLOAD))
    engine.write_memory(BASE, code.hex(), session_id=sid)
    engine.write_memory(SRC, PAYLOAD.hex(), session_id=sid)
    end = BASE + len(code)
    result = engine.emulate_until(session_id=sid, start=hex(BASE), end=hex(end), max_instructions=1000)
    assert result["stop_reason"] == "until"
    log = engine.get_api_log(sid)
    names = [call["name"] for call in log["calls"]]
    assert names == ["VirtualAlloc", "memcpy"]
    dest = int(log["calls"][0]["return_value"], 16)
    assert dest % 0x1000 == 0
    copied = engine.read_memory(dest, len(PAYLOAD), session_id=sid)
    assert bytes.fromhex(copied["hex"]) == PAYLOAD
