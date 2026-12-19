"""Stack-string builder and Tenet trace export."""

from __future__ import annotations

import re

from tests.helpers import x64_stack_string

LINE_RE = re.compile(
    r"^(?:(?:[A-Za-z][A-Za-z0-9]*=0x[0-9a-fA-F]+)|(?:mr|mw|mrw)=0x[0-9a-fA-F]+:[0-9a-fA-F]+)"
    r"(?:,(?:(?:[A-Za-z][A-Za-z0-9]*=0x[0-9a-fA-F]+)|(?:mr|mw|mrw)=0x[0-9a-fA-F]+:[0-9a-fA-F]+))*$"
)

BASE = 0x10000000


def test_stack_string_and_tenet_export(engine) -> None:
    code = x64_stack_string(b"TENET_OK")
    info = engine.create_session(shellcode_hex=code.hex(), arch="x64", base=hex(BASE), kind="shellcode")
    sid = info["session_id"]
    engine.trace_start(sid)
    end = BASE + len(code)
    result = engine.emulate_until(session_id=sid, start=hex(BASE), end=hex(end), max_instructions=1000)
    assert result["instructions"] >= 4
    engine.trace_stop(sid)
    summary = engine.trace_summary(sid)
    assert summary["instructions"] >= 4
    assert summary["unique_addresses"] >= 4
    strings = engine.extract_strings(session_id=sid, min_length=4)
    assert any(item["value"] == "TENET_OK" for item in strings["strings"])
    exported = engine.export_tenet(sid)
    trace = exported["trace"]
    assert exported["format"] == "tenet"
    lines = [line for line in trace.splitlines() if line.strip()]
    assert len(lines) >= 2
    for line in lines:
        assert LINE_RE.match(line), line
        assert "rip=0x" in line
        assert ",," not in line
    # Memory writes from the stack-string stores must appear.
    assert any("mw=0x" in line for line in lines)
    # First line dumps a full GPR set including rsp.
    assert "rsp=0x" in lines[0]
    assert "rax=0x" in lines[0]
