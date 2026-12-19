"""Snapshot create / mutate / restore rollback."""

from __future__ import annotations

BASE = 0x10000000
BUF = 0x10003000


def test_snapshot_restore_rolls_back_registers_and_memory(engine) -> None:
    info = engine.create_session(shellcode_hex="90c3", arch="x64", base=hex(BASE), kind="shellcode")
    sid = info["session_id"]
    engine.map_memory(BUF, 0x1000, session_id=sid, name="scratch")
    engine.write_registers({"rax": "0x1111", "rbx": "0x2222", "rcx": "0x3333"}, session_id=sid)
    engine.write_memory(BUF, b"original-bytes!!".hex(), session_id=sid)
    before_regs = engine.read_registers(sid)["registers"]
    before_mem = engine.read_memory(BUF, 16, session_id=sid)["hex"]
    snap = engine.snapshot_create(sid)

    engine.write_registers({"rax": "0xaaaa", "rbx": "0xbbbb", "rip": hex(BASE + 1)}, session_id=sid)
    engine.write_memory(BUF, b"mutated-bytes!!!".hex(), session_id=sid)
    mutated = engine.diff_state(snap["snapshot_id"], session_id=sid)
    assert "rax" in mutated["registers"]
    assert mutated["memory"]

    restored = engine.snapshot_restore(snap["snapshot_id"], session_id=sid)
    after_regs = engine.read_registers(sid)["registers"]
    after_mem = engine.read_memory(BUF, 16, session_id=sid)["hex"]
    assert after_mem == before_mem
    for name in ("rax", "rbx", "rcx", "rip", "rsp"):
        assert after_regs[name] == before_regs[name]
    assert restored["snapshot_id"] == snap["snapshot_id"]
    rolled = engine.diff_state(snap["snapshot_id"], session_id=sid)
    assert rolled["registers"] == {}
    assert rolled["memory"] == []
    listed = engine.snapshot_list(sid)
    assert listed["snapshots"][0]["snapshot_id"] == snap["snapshot_id"]
