"""Windows TEB/PEB, fake DLL exports, and PEB-walking shellcode."""

from __future__ import annotations

import struct

from emu_mcp.winenv import ror13_hash

BASE = 0x10000000
CIPHER_ADDR = 0x10002000
NAME_ADDR = 0x10003000
PLAINTEXT = b"EMU_WINEXEC_OK\x00"
XOR_KEY = 0x5A
HASH_VIRTUALALLOC = ror13_hash("VirtualAlloc")
HASH_WINEXEC = ror13_hash("WinExec")
HASH_GETPROCADDRESS = ror13_hash("GetProcAddress")


def _xor(data: bytes, key: int = XOR_KEY) -> bytes:
    return bytes(b ^ key for b in data)


class _Asm:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str]] = []

    def label(self, name: str) -> None:
        self.labels[name] = len(self.buf)

    def emit(self, data: bytes) -> None:
        self.buf.extend(data)

    def rel8(self, opcode: int, label: str) -> None:
        self.emit(bytes([opcode, 0x00]))
        self.fixups.append((len(self.buf) - 1, label, 1, opcode))

    def jcc32(self, opcode: int, label: str) -> None:
        # Near Jcc: 0F 8x rel32. opcode is the short Jcc (0x74 je, 0x75 jne, ...).
        self.emit(bytes([0x0F, 0x80 | (opcode & 0x0F), 0, 0, 0, 0]))
        self.fixups.append((len(self.buf) - 4, label, 4, opcode))

    def finish(self) -> bytes:
        for offset, label, size, _opcode in self.fixups:
            rel = self.labels[label] - (offset + size)
            if size == 1:
                if not -128 <= rel <= 127:
                    raise ValueError(f"rel8 overflow for {label}: {rel}")
                self.buf[offset] = rel & 0xFF
            else:
                self.buf[offset : offset + 4] = int(rel).to_bytes(4, "little", signed=True)
        return bytes(self.buf)


def x64_peb_ror13_winexec_shellcode() -> bytes:
    """gs:[0x60] PEB walk, ROR13 VirtualAlloc+WinExec, XOR-decrypt, WinExec."""
    a = _Asm()
    a.emit(bytes.fromhex("65488b042560000000"))  # mov rax, gs:[0x60]
    a.emit(bytes.fromhex("488b4018"))  # mov rax, [rax+0x18] ; Ldr
    a.emit(bytes.fromhex("4c8d7020"))  # lea r14, [rax+0x20]
    a.emit(bytes.fromhex("488b7020"))  # mov rsi, [rax+0x20]

    a.label("walk")
    a.emit(bytes.fromhex("4c39f6"))  # cmp rsi, r14
    a.jcc32(0x74, "fail")
    a.emit(bytes.fromhex("0fb74e48"))  # movzx ecx, word [rsi+0x48]
    a.emit(bytes.fromhex("83f918"))  # cmp ecx, 24
    a.rel8(0x75, "next_mod")
    a.emit(bytes.fromhex("488b7e50"))  # mov rdi, [rsi+0x50]
    a.emit(b"\x48\xb8" + "kern".encode("utf-16le"))
    a.emit(bytes.fromhex("483b07"))
    a.rel8(0x75, "next_mod")
    a.emit(b"\x48\xb8" + "el32".encode("utf-16le"))
    a.emit(bytes.fromhex("483b4708"))
    a.rel8(0x75, "next_mod")
    a.emit(b"\x48\xb8" + ".dll".encode("utf-16le"))
    a.emit(bytes.fromhex("483b4710"))
    a.rel8(0x75, "next_mod")
    a.emit(bytes.fromhex("488b5e20"))  # mov rbx, [rsi+0x20] ; DllBase
    a.rel8(0xEB, "resolve")

    a.label("next_mod")
    a.emit(bytes.fromhex("488b36"))
    a.rel8(0xEB, "walk")

    a.label("resolve")
    a.emit(bytes.fromhex("8b433c"))
    a.emit(bytes.fromhex("488d3c03"))
    a.emit(bytes.fromhex("8b8788000000"))  # PE32+ export RVA
    a.emit(bytes.fromhex("488d3403"))
    a.emit(bytes.fromhex("8b4e18"))
    a.emit(bytes.fromhex("448b4620"))
    a.emit(bytes.fromhex("4901d8"))
    a.emit(bytes.fromhex("448b4e24"))
    a.emit(bytes.fromhex("4901d9"))
    a.emit(bytes.fromhex("448b561c"))
    a.emit(bytes.fromhex("4901da"))
    a.emit(bytes.fromhex("4d31e4"))
    a.emit(bytes.fromhex("4d31ed"))

    a.label("export_loop")
    a.emit(bytes.fromhex("85c9"))
    a.rel8(0x74, "exports_done")
    a.emit(bytes.fromhex("418b00"))
    a.emit(bytes.fromhex("488d3c03"))
    a.emit(bytes.fromhex("31c0"))

    a.label("hash")
    a.emit(bytes.fromhex("0fb617"))
    a.emit(bytes.fromhex("84d2"))
    a.rel8(0x74, "hash_done")
    a.emit(bytes.fromhex("c1c80d"))
    a.emit(bytes.fromhex("01d0"))
    a.emit(bytes.fromhex("48ffc7"))
    a.rel8(0xEB, "hash")

    a.label("hash_done")
    a.emit(b"\x3d" + struct.pack("<I", HASH_VIRTUALALLOC))
    a.rel8(0x75, "check_winexec")
    a.emit(bytes.fromhex("66418b11"))
    a.emit(bytes.fromhex("0fb7d2"))
    a.emit(bytes.fromhex("418b0492"))
    a.emit(bytes.fromhex("4c8d2403"))
    a.rel8(0xEB, "next_export")

    a.label("check_winexec")
    a.emit(b"\x3d" + struct.pack("<I", HASH_WINEXEC))
    a.rel8(0x75, "next_export")
    a.emit(bytes.fromhex("66418b11"))
    a.emit(bytes.fromhex("0fb7d2"))
    a.emit(bytes.fromhex("418b0492"))
    a.emit(bytes.fromhex("4c8d2c03"))

    a.label("next_export")
    a.emit(bytes.fromhex("4983c004"))
    a.emit(bytes.fromhex("4983c102"))
    a.emit(bytes.fromhex("ffc9"))
    a.rel8(0xEB, "export_loop")

    a.label("exports_done")
    a.emit(bytes.fromhex("4d85e4"))
    a.jcc32(0x74, "fail")
    a.emit(bytes.fromhex("4d85ed"))
    a.jcc32(0x74, "fail")

    a.emit(bytes.fromhex("4883ec28"))
    a.emit(bytes.fromhex("4831c9"))
    a.emit(bytes.fromhex("48c7c200100000"))
    a.emit(bytes.fromhex("49c7c000300000"))
    a.emit(bytes.fromhex("49c7c104000000"))
    a.emit(bytes.fromhex("41ffd4"))  # call r12 VirtualAlloc
    a.emit(bytes.fromhex("4989c7"))  # mov r15, rax
    a.emit(bytes.fromhex("4c89ff"))  # mov rdi, r15
    a.emit(b"\x48\xbe" + struct.pack("<Q", CIPHER_ADDR))
    a.emit(b"\xb9" + struct.pack("<I", len(PLAINTEXT)))

    a.label("decrypt")
    a.emit(bytes.fromhex("8a06"))
    a.emit(bytes([0x34, XOR_KEY]))
    a.emit(bytes.fromhex("8807"))
    a.emit(bytes.fromhex("48ffc6"))
    a.emit(bytes.fromhex("48ffc7"))
    a.emit(bytes.fromhex("ffc9"))
    a.rel8(0x75, "decrypt")

    a.emit(bytes.fromhex("4c89f9"))  # mov rcx, r15
    a.emit(bytes.fromhex("48c7c201000000"))
    a.emit(bytes.fromhex("41ffd5"))  # call r13 WinExec
    a.emit(bytes.fromhex("4883c428"))
    a.emit(b"\xc3")

    a.label("fail")
    a.emit(b"\xc3")
    return a.finish()


def x86_peb_getproc_isdebugger_shellcode(name_addr: int = NAME_ADDR) -> bytes:
    """fs:[0x30] PEB walk, resolve GetProcAddress, call IsDebuggerPresent."""
    a = _Asm()
    a.emit(bytes.fromhex("64a130000000"))  # mov eax, fs:[0x30]
    a.emit(bytes.fromhex("8b400c"))  # mov eax, [eax+0x0c]
    a.emit(bytes.fromhex("89c5"))  # mov ebp, eax
    a.emit(bytes.fromhex("8d5514"))  # lea edx, [ebp+0x14]
    a.emit(bytes.fromhex("8b7514"))  # mov esi, [ebp+0x14]

    a.label("walk")
    a.emit(bytes.fromhex("39d6"))  # cmp esi, edx
    a.jcc32(0x74, "fail")
    a.emit(bytes.fromhex("0fb74e24"))  # movzx ecx, word [esi+0x24]
    a.emit(bytes.fromhex("83f918"))
    a.rel8(0x75, "next_mod")
    a.emit(bytes.fromhex("8b7e28"))  # mov edi, [esi+0x28]
    a.emit(b"\xb8" + "ke".encode("utf-16le"))
    a.emit(bytes.fromhex("3b07"))
    a.rel8(0x75, "next_mod")
    a.emit(b"\xb8" + "rn".encode("utf-16le"))
    a.emit(bytes.fromhex("3b4704"))
    a.rel8(0x75, "next_mod")
    a.emit(b"\xb8" + "el".encode("utf-16le"))
    a.emit(bytes.fromhex("3b4708"))
    a.rel8(0x75, "next_mod")
    a.emit(b"\xb8" + "32".encode("utf-16le"))
    a.emit(bytes.fromhex("3b470c"))
    a.rel8(0x75, "next_mod")
    a.emit(bytes.fromhex("8b5e10"))  # mov ebx, [esi+0x10] ; DllBase
    a.rel8(0xEB, "resolve")

    a.label("next_mod")
    a.emit(bytes.fromhex("8b36"))
    a.rel8(0xEB, "walk")

    a.label("resolve")
    a.emit(bytes.fromhex("8b433c"))
    a.emit(bytes.fromhex("8d3c03"))  # lea edi, [ebx+eax]
    a.emit(bytes.fromhex("8b4778"))  # PE32 export RVA
    a.emit(bytes.fromhex("8d3403"))  # lea esi, [ebx+eax]
    a.emit(bytes.fromhex("8b4e18"))  # NumberOfNames
    a.emit(bytes.fromhex("8b7e20"))
    a.emit(bytes.fromhex("01df"))  # AddressOfNames
    a.emit(bytes.fromhex("8b6e24"))
    a.emit(bytes.fromhex("01dd"))  # AddressOfNameOrdinals in ebp
    a.emit(bytes.fromhex("8b561c"))
    a.emit(bytes.fromhex("01da"))  # AddressOfFunctions in edx
    a.emit(bytes.fromhex("31c0"))  # resolved GetProcAddress = 0

    a.label("export_loop")
    a.emit(bytes.fromhex("85c9"))
    a.rel8(0x74, "exports_done")
    a.emit(bytes.fromhex("8b07"))  # mov eax, [edi]
    a.emit(bytes.fromhex("8d3403"))  # lea esi, [ebx+eax]
    a.emit(bytes.fromhex("51"))  # push ecx
    a.emit(bytes.fromhex("31c0"))

    a.label("hash")
    a.emit(bytes.fromhex("31c9"))  # xor ecx, ecx
    a.emit(bytes.fromhex("8a0e"))  # mov cl, [esi]
    a.emit(bytes.fromhex("84c9"))
    a.rel8(0x74, "hash_done")
    a.emit(bytes.fromhex("c1c80d"))  # ror eax, 13
    a.emit(bytes.fromhex("01c8"))  # add eax, ecx
    a.emit(bytes.fromhex("46"))  # inc esi
    a.rel8(0xEB, "hash")

    a.label("hash_done")
    a.emit(bytes.fromhex("59"))  # pop ecx
    a.emit(b"\x3d" + struct.pack("<I", HASH_GETPROCADDRESS))
    a.rel8(0x75, "next_export")
    a.emit(bytes.fromhex("0fb74500"))  # movzx eax, word [ebp]
    a.emit(bytes.fromhex("8b0482"))  # mov eax, [edx+eax*4]
    a.emit(bytes.fromhex("01d8"))  # add eax, ebx
    a.rel8(0xEB, "exports_done")

    a.label("next_export")
    a.emit(bytes.fromhex("83c704"))  # add edi, 4
    a.emit(bytes.fromhex("83c502"))  # add ebp, 2
    a.emit(bytes.fromhex("49"))  # dec ecx
    a.rel8(0xEB, "export_loop")

    a.label("exports_done")
    a.emit(bytes.fromhex("85c0"))
    a.jcc32(0x74, "fail")
    a.emit(b"\x68" + struct.pack("<I", name_addr))  # push IsDebuggerPresent
    a.emit(bytes.fromhex("53"))  # push ebx ; kernel32
    a.emit(bytes.fromhex("ffd0"))  # call eax ; GetProcAddress
    a.emit(bytes.fromhex("ffd0"))  # call eax ; IsDebuggerPresent
    a.emit(b"\xc3")

    a.label("fail")
    a.emit(bytes.fromhex("31c0"))
    a.emit(b"\xc3")
    return a.finish()


def test_x64_gs_peb_and_module_list(engine) -> None:
    info = engine.create_session(
        shellcode_hex="90",
        arch="x64",
        base=hex(BASE),
        os="windows",
        kind="shellcode",
    )
    sid = info["session_id"]
    assert info["win_env"] is True
    env = engine.setup_windows_env(session_id=sid)
    names = {item["name"] for item in env["dlls"]}
    assert {
        "ntdll.dll",
        "kernel32.dll",
        "kernelbase.dll",
        "advapi32.dll",
        "wininet.dll",
        "winhttp.dll",
        "ws2_32.dll",
        "user32.dll",
        "msvcrt.dll",
    } <= names
    session = engine.manager.get(sid)
    peb = session.read_pointer(0x7FF00060)
    assert peb == 0x7FF01000
    ldr = session.read_pointer(peb + 0x18)
    flink = session.read_pointer(ldr + 0x20)
    # First InMemoryOrder entry is the EXE; walk until kernel32.dll.
    found = False
    seen = 0
    cursor = flink
    head = ldr + 0x20
    while cursor != head and seen < 16:
        length = int.from_bytes(session.read_memory_raw(cursor + 0x48, 2), "little")
        buf = session.read_pointer(cursor + 0x50)
        name = session.read_memory_raw(buf, length).decode("utf-16le")
        if name.lower() == "kernel32.dll":
            found = True
            dll_base = session.read_pointer(cursor + 0x20)
            assert session.read_memory_raw(dll_base, 2) == b"MZ"
            break
        cursor = session.read_pointer(cursor)
        seen += 1
    assert found


def test_x64_peb_ror13_virtualalloc_winexec(engine) -> None:
    code = x64_peb_ror13_winexec_shellcode()
    info = engine.create_session(
        shellcode_hex=code.hex(),
        arch="x64",
        base=hex(BASE),
        os="windows",
        kind="shellcode",
    )
    sid = info["session_id"]
    engine.write_memory(CIPHER_ADDR, _xor(PLAINTEXT).hex(), session_id=sid)
    result = engine.emulate_until(
        session_id=sid,
        start=hex(BASE),
        max_instructions=200000,
        timeout_ms=10000,
    )
    assert result["stop_reason"] in {"until", "completed"}
    log = engine.get_api_log(sid)
    names = [call["name"] for call in log["calls"]]
    assert "VirtualAlloc" in names
    assert "WinExec" in names
    va = next(call for call in log["calls"] if call["name"] == "VirtualAlloc")
    we = next(call for call in log["calls"] if call["name"] == "WinExec")
    assert int(va["args"][0], 16) == 0
    assert int(va["args"][1], 16) == 0x1000
    assert int(va["args"][2], 16) == 0x3000
    assert int(va["args"][3], 16) == 4
    buf = int(va["return_value"], 16)
    assert buf != 0
    assert int(we["args"][0], 16) == buf
    assert int(we["args"][1], 16) == 1
    assert we.get("details", {}).get("lpCmdLine") == "EMU_WINEXEC_OK"
    dumped = engine.read_memory(buf, len(PLAINTEXT), session_id=sid)
    assert bytes.fromhex(dumped["hex"]) == PLAINTEXT


def test_x86_fs_peb_getprocaddress_isdebuggerpresent(engine) -> None:
    code = x86_peb_getproc_isdebugger_shellcode()
    info = engine.create_session(
        shellcode_hex=code.hex(),
        arch="x86",
        base=hex(BASE),
        os="windows",
        kind="shellcode",
    )
    sid = info["session_id"]
    engine.write_memory(NAME_ADDR, b"IsDebuggerPresent\x00".hex(), session_id=sid)
    session = engine.manager.get(sid)
    peb = int.from_bytes(session.read_memory_raw(0x7FF00030, 4), "little")
    assert peb == 0x7FF01000
    result = engine.emulate_until(
        session_id=sid,
        start=hex(BASE),
        max_instructions=200000,
        timeout_ms=10000,
    )
    assert result["stop_reason"] in {"until", "completed"}
    log = engine.get_api_log(sid)
    names = [call["name"] for call in log["calls"]]
    assert "GetProcAddress" in names
    assert "IsDebuggerPresent" in names
    gpa = next(call for call in log["calls"] if call["name"] == "GetProcAddress")
    dbg = next(call for call in log["calls"] if call["name"] == "IsDebuggerPresent")
    assert gpa.get("details", {}).get("lpProcName") == "IsDebuggerPresent"
    assert int(dbg["return_value"], 16) == 0
    eax = engine.read_registers(sid, names=["eax"])["registers"]["eax"]
    assert int(eax, 16) == 0


def test_getprocaddress_resolves_fake_kernel32_export(engine) -> None:
    info = engine.create_session(
        shellcode_hex="90",
        arch="x64",
        base=hex(BASE),
        os="windows",
        kind="shellcode",
    )
    sid = info["session_id"]
    session = engine.manager.get(sid)
    kernel32 = session.win_env.dlls["kernel32.dll"].base
    expected = session.win_env.dlls["kernel32.dll"].exports["virtualalloc"]
    name_addr = 0x10004000
    engine.write_memory(name_addr, b"VirtualAlloc\x00".hex(), session_id=sid)
    resolved = session.stubber._get_proc_address([kernel32, name_addr])
    assert resolved == expected


def test_windows_pe_session_auto_enables_winenv(engine) -> None:
    from tests.helpers import build_pe32plus_x64

    info = engine.create_session(data_hex=build_pe32plus_x64(b"\x90\xc3").hex(), kind="binary")
    assert info["os"] == "windows"
    assert info["win_env"] is True
    disabled = engine.create_session(
        data_hex=build_pe32plus_x64(b"\x90\xc3").hex(),
        kind="binary",
        init_win_env=False,
    )
    assert disabled["win_env"] is False
