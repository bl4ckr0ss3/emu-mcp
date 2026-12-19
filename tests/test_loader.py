"""Binary loader coverage for ELF, PE, and Mach-O fixtures."""

from __future__ import annotations

from pathlib import Path

from emu_mcp.loader import load_bytes, load_path, load_shellcode
from tests.helpers import build_elf64_x64, build_macho64_x64, build_pe32plus_x64, write_fixture


NOP_RET = b"\x90\xc3"


def test_shellcode_defaults_to_x64() -> None:
    image = load_shellcode(b"\x90\xc3")
    assert image.format == "shellcode"
    assert image.arch == "x64"
    assert image.entry == 0x10000000


def test_load_elf_pe_macho_bytes() -> None:
    elf = load_bytes(build_elf64_x64(NOP_RET))
    pe = load_bytes(build_pe32plus_x64(NOP_RET))
    macho = load_bytes(build_macho64_x64(NOP_RET))
    assert elf.format == "elf" and elf.arch == "x64" and elf.os == "linux"
    assert pe.format == "pe" and pe.arch == "x64" and pe.os == "windows"
    assert macho.format == "macho" and macho.arch == "x64" and macho.os == "macos"
    assert elf.entry != 0
    assert pe.entry == 0x140001000
    assert macho.entry != 0


def test_load_path_roundtrip(tmp_path: Path, engine) -> None:
    elf_path = write_fixture(tmp_path / "sample.elf", build_elf64_x64(NOP_RET))
    image = load_path(elf_path)
    assert image.path == str(elf_path)
    info = engine.create_session(path=str(elf_path))
    assert info["format"] == "elf"
    engine.emulate_until(session_id=info["session_id"], max_instructions=8, timeout_ms=1000)
    engine.close_session(info["session_id"])


def test_pe_and_macho_sessions_map_entry(engine) -> None:
    pe = engine.create_session(data_hex=build_pe32plus_x64(NOP_RET).hex(), kind="binary")
    macho = engine.create_session(data_hex=build_macho64_x64(NOP_RET).hex(), kind="binary")
    assert pe["os"] == "windows"
    assert pe["abi"] == "win64"
    assert macho["format"] == "macho"
    pc = engine.read_registers(pe["session_id"], names=["rip"])["registers"]["rip"]
    assert pc == pe["entry"]
