"""Regression coverage for real ELF PLT/GOT stubbing and symbol inspection."""

from __future__ import annotations

import subprocess
from pathlib import Path

C_SOURCE = r"""
#include <stddef.h>
extern void *malloc(size_t);
extern void *memcpy(void *, const void *, size_t);
static const char ENC[] = { 'H'^0x5a, 'I'^0x5a, '!'^0x5a, 0^0x5a };
volatile char *g_out;
void stage(void) {
    char *buf = (char *)malloc(4);
    memcpy(buf, ENC, 4);
    for (int i = 0; i < 4; i++) buf[i] ^= 0x5a;
    g_out = buf;
}
int main(void) { stage(); return 0; }
"""


def _compile_elf(tmp_path: Path) -> Path:
    src = tmp_path / "stage.c"
    out = tmp_path / "stage.elf"
    src.write_text(C_SOURCE, encoding="utf-8")
    subprocess.run(
        [
            "gcc",
            "-O0",
            "-g",
            "-no-pie",
            "-fno-stack-protector",
            "-fno-builtin",
            "-fcf-protection=none",
            "-o",
            str(out),
            str(src),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return out


def test_stub_api_rebinds_existing_elf_imports(engine, tmp_path: Path) -> None:
    elf = _compile_elf(tmp_path)
    info = engine.create_session(path=str(elf))
    sid = info["session_id"]
    symbols = engine.list_symbols(sid, query="stage")
    assert any(item["name"] == "stage" for item in symbols["symbols"])
    imports = engine.list_imports(sid)
    names = {item["name"] for item in imports["imports"]}
    assert "malloc" in names and "memcpy" in names

    first_malloc = next(item for item in imports["imports"] if item["name"] == "malloc")
    rebound = engine.stub_api("malloc", session_id=sid, argc=1)
    rebound_memcpy = engine.stub_api("memcpy", session_id=sid, argc=3)
    assert rebound["address"] == first_malloc["stub"]
    imports_after = engine.list_imports(sid)
    malloc_after = next(item for item in imports_after["imports"] if item["name"] == "malloc")
    memcpy_after = next(item for item in imports_after["imports"] if item["name"] == "memcpy")
    assert malloc_after["stub"] == rebound["address"]
    assert memcpy_after["stub"] == rebound_memcpy["address"]
    got = engine.read_memory(malloc_after["iat"], 8, session_id=sid)
    assert int.from_bytes(bytes.fromhex(got["hex"]), "little") == int(rebound["address"], 16)

    stage = next(item["address"] for item in symbols["symbols"] if item["name"] == "stage")
    engine.write_registers({"rip": stage}, session_id=sid)
    snap = engine.snapshot_create(sid)
    result = engine.emulate_until(session_id=sid, start=stage, max_instructions=5000, timeout_ms=5000)
    assert result["fault"] is None
    log = engine.get_api_log(sid)
    assert [call["name"] for call in log["calls"]] == ["malloc", "memcpy"]
    strings = engine.extract_strings(session_id=sid, min_length=3)
    assert any(item["value"] == "HI!" for item in strings["strings"])
    diff = engine.diff_state(snap["snapshot_id"], session_id=sid)
    assert diff["memory"]


def test_stub_api_reuses_named_stub_on_shellcode(engine) -> None:
    info = engine.create_session(shellcode_hex="90", arch="x64", kind="shellcode")
    sid = info["session_id"]
    first = engine.stub_api("malloc", session_id=sid)
    second = engine.stub_api("malloc", session_id=sid, argc=1)
    assert first["address"] == second["address"]
