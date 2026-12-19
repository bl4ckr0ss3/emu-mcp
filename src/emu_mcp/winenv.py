"""Synthetic Windows TEB, PEB, PEB_LDR_DATA, and fake DLL export tables.

Builds realistic in-memory Windows user-mode process structures inside Unicorn so
x86 (`fs:[0x30]`) and x64 (`gs:[0x60]`) PEB-walking shellcode and packed Windows
PEs can resolve DLL bases and exported APIs dynamically at runtime, routing every
resolved call through `ApiStubber`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from unicorn.x86_const import (
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_ES,
    UC_X86_REG_FS,
    UC_X86_REG_GDTR,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_MSR,
    UC_X86_REG_SS,
)

from emu_mcp.errors import EmuMcpError
from emu_mcp.stubber import HEAP_BASE, STUB_SLOT
from emu_mcp.util import PAGE_SIZE, align_up, hex_addr

if TYPE_CHECKING:
    from emu_mcp.session import EmulationSession

WIN_TEB_BASE = 0x000000007FF00000
WIN_PEB_BASE = 0x000000007FF01000
WIN_GDT_BASE = 0x000000007FF02000
WIN_LDR_BASE = 0x000000007FF04000
WIN_LDR_SIZE = 0x00008000
FAKE_DLL_BASE = 0x0000000076000000
FAKE_DLL_STRIDE = 0x00100000

# Ordered to match typical Windows process module load order after the main EXE.
DEFAULT_DLL_EXPORTS: dict[str, tuple[str, ...]] = {
    "ntdll.dll": (
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "RtlAllocateHeap",
        "RtlMoveMemory",
        "RtlZeroMemory",
        "memcpy",
        "memmove",
        "memset",
        "strcmp",
        "strcpy",
        "strlen",
        "strncpy",
        "wcslen",
    ),
    "kernel32.dll": (
        "CheckRemoteDebuggerPresent",
        "CreateProcessA",
        "CreateProcessW",
        "GetLastError",
        "GetModuleHandleA",
        "GetModuleHandleW",
        "GetProcAddress",
        "GetProcessHeap",
        "GetTickCount",
        "GetTickCount64",
        "GlobalAlloc",
        "HeapAlloc",
        "HeapFree",
        "HeapReAlloc",
        "IsDebuggerPresent",
        "LoadLibraryA",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "LoadLibraryW",
        "LocalAlloc",
        "RtlMoveMemory",
        "RtlZeroMemory",
        "SetLastError",
        "Sleep",
        "VirtualAlloc",
        "VirtualAllocEx",
        "VirtualFree",
        "VirtualProtect",
        "WinExec",
        "lstrcpyA",
        "lstrlenA",
        "lstrlenW",
    ),
    "kernelbase.dll": (
        "CheckRemoteDebuggerPresent",
        "CreateProcessA",
        "CreateProcessW",
        "GetLastError",
        "GetModuleHandleA",
        "GetModuleHandleW",
        "GetProcAddress",
        "GetProcessHeap",
        "GetTickCount",
        "GetTickCount64",
        "GlobalAlloc",
        "HeapAlloc",
        "HeapFree",
        "HeapReAlloc",
        "IsDebuggerPresent",
        "LoadLibraryA",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "LoadLibraryW",
        "LocalAlloc",
        "SetLastError",
        "Sleep",
        "VirtualAlloc",
        "VirtualAllocEx",
        "VirtualFree",
        "VirtualProtect",
        "lstrcpyA",
        "lstrlenA",
        "lstrlenW",
    ),
    "advapi32.dll": (
        "CryptAcquireContextA",
        "OpenProcessToken",
        "RegCloseKey",
        "RegOpenKeyExA",
        "RegQueryValueExA",
    ),
    "wininet.dll": (
        "HttpOpenRequestA",
        "HttpSendRequestA",
        "InternetCloseHandle",
        "InternetConnectA",
        "InternetOpenA",
        "InternetOpenUrlA",
        "InternetOpenW",
        "InternetReadFile",
    ),
    "winhttp.dll": (
        "WinHttpCloseHandle",
        "WinHttpConnect",
        "WinHttpOpen",
        "WinHttpOpenRequest",
        "WinHttpSendRequest",
    ),
    "ws2_32.dll": (
        "WSACleanup",
        "WSAStartup",
        "closesocket",
        "connect",
        "recv",
        "send",
        "socket",
    ),
    "user32.dll": (
        "FindWindowA",
        "GetForegroundWindow",
        "MessageBoxA",
        "MessageBoxW",
    ),
    "msvcrt.dll": (
        "calloc",
        "free",
        "malloc",
        "memcpy",
        "memmove",
        "memset",
        "realloc",
        "strcmp",
        "strcpy",
        "strlen",
        "strncpy",
        "wcslen",
    ),
}


@dataclass
class FakeDllInfo:
    name: str
    full_path: str
    base: int
    size: int
    export_dir_rva: int
    exports: dict[str, int] = field(default_factory=dict)  # lowercase name -> VA
    ordinals: dict[int, int] = field(default_factory=dict)  # ordinal -> VA


@dataclass
class WindowsEnvState:
    arch: str
    teb_base: int
    peb_base: int
    ldr_base: int
    gdt_base: int | None
    dlls: dict[str, FakeDllInfo] = field(default_factory=dict)  # lowercase name -> info
    by_base: dict[int, FakeDllInfo] = field(default_factory=dict)

    def resolve_export(self, module_base: int, name_or_ordinal: str | int) -> int | None:
        dll = self.by_base.get(module_base)
        if dll is None:
            return None
        if isinstance(name_or_ordinal, int):
            return dll.ordinals.get(name_or_ordinal)
        return dll.exports.get(name_or_ordinal.lower())

    def as_dict(self) -> dict[str, Any]:
        return {
            "arch": self.arch,
            "teb": hex_addr(self.teb_base),
            "peb": hex_addr(self.peb_base),
            "ldr": hex_addr(self.ldr_base),
            "gdt": hex_addr(self.gdt_base) if self.gdt_base is not None else None,
            "dlls": [
                {
                    "name": info.name,
                    "path": info.full_path,
                    "base": hex_addr(info.base),
                    "size": info.size,
                    "exports": len(info.exports),
                }
                for info in self.dlls.values()
            ],
        }


def ror13_hash(name: str) -> int:
    """Standard Metasploit/Windows shellcode ROR13 hash over ASCII bytes."""
    h = 0
    for ch in name.encode("ascii"):
        h = (((h >> 13) | (h << 19)) & 0xFFFFFFFF)
        h = (h + ch) & 0xFFFFFFFF
    return h


def _make_gdt_entry(base: int, limit: int, access: int, flags: int) -> bytes:
    entry = limit & 0xFFFF
    entry |= (base & 0xFFFFFF) << 16
    entry |= (access & 0xFF) << 40
    entry |= ((limit >> 16) & 0xF) << 48
    entry |= (flags & 0xF) << 52
    entry |= ((base >> 24) & 0xFF) << 56
    return struct.pack("<Q", entry)


def _setup_x86_gdt(session: EmulationSession, teb_base: int) -> int:
    """Map a 32-bit protected-mode GDT so `fs:[0x30]` resolves to TEB+0x30."""
    session.map_region(WIN_GDT_BASE, PAGE_SIZE, name="gdt", perm="rw", kind="winenv")
    gdt = bytearray(0x100)
    entries = {
        1: _make_gdt_entry(0, 0xFFFFF, 0x9A, 0xC),  # 0x08 flat ring-0 code
        2: _make_gdt_entry(0, 0xFFFFF, 0x92, 0xC),  # 0x10 flat ring-0 data
        3: _make_gdt_entry(0, 0xFFFFF, 0xFA, 0xC),  # 0x1B flat ring-3 code
        4: _make_gdt_entry(0, 0xFFFFF, 0xF2, 0xC),  # 0x23 flat ring-3 data
        7: _make_gdt_entry(teb_base, 0x1000, 0x92, 0x4),  # 0x38 FS -> TEB
    }
    for idx, raw in entries.items():
        gdt[idx * 8 : (idx + 1) * 8] = raw
    session.write_memory_raw(WIN_GDT_BASE, bytes(gdt))
    session.uc.reg_write(UC_X86_REG_GDTR, (0, WIN_GDT_BASE, len(gdt) - 1, 0))
    session.uc.reg_write(UC_X86_REG_CS, 0x08)
    session.uc.reg_write(UC_X86_REG_DS, 0x10)
    session.uc.reg_write(UC_X86_REG_ES, 0x10)
    session.uc.reg_write(UC_X86_REG_SS, 0x10)
    session.uc.reg_write(UC_X86_REG_FS, 0x38)
    return WIN_GDT_BASE


def _build_fake_dll_image(
    session: EmulationSession,
    dll_name: str,
    dll_base: int,
    export_names: tuple[str, ...],
) -> FakeDllInfo:
    """Build a valid in-memory PE32/PE32+ DLL image with sorted export tables."""
    is64 = session.spec.name == "x64"
    sorted_names = sorted(set(export_names))
    count = len(sorted_names)

    text_rva = 0x1000
    text_size = align_up(max(count * STUB_SLOT, 0x100), PAGE_SIZE)
    edata_rva = text_rva + text_size

    # Build .edata content first so we know its exact size.
    # Layout inside .edata:
    #   +0x00: IMAGE_EXPORT_DIRECTORY (40 bytes)
    #   +0x28: AddressOfFunctions (4 * count)
    #   +...:  AddressOfNames (4 * count)
    #   +...:  AddressOfNameOrdinals (2 * count, padded to 4)
    #   +...:  ASCII DLL name + null, then each ASCII export name + null
    funcs_off = 40
    names_off = funcs_off + 4 * count
    ords_off = names_off + 4 * count
    strings_off = (ords_off + 2 * count + 3) & ~3

    str_blob = bytearray()
    dll_name_rva = edata_rva + strings_off
    str_blob.extend(dll_name.encode("ascii") + b"\x00")

    name_rvas: list[int] = []
    func_rvas: list[int] = []
    exports_map: dict[str, int] = {}
    ordinals_map: dict[int, int] = {}

    for idx, exp_name in enumerate(sorted_names):
        name_rva = edata_rva + strings_off + len(str_blob)
        str_blob.extend(exp_name.encode("ascii") + b"\x00")
        name_rvas.append(name_rva)
        func_rva = text_rva + idx * STUB_SLOT
        func_rvas.append(func_rva)
        va = dll_base + func_rva
        exports_map[exp_name.lower()] = va
        ordinals_map[idx + 1] = va

    edata = bytearray(strings_off + len(str_blob))
    # IMAGE_EXPORT_DIRECTORY (10 DWORDs / WORDs = 40 bytes)
    struct.pack_into(
        "<IIHHIIIIIII",
        edata,
        0,
        0,  # Characteristics
        0x65000000,  # TimeDateStamp
        0,  # MajorVersion
        0,  # MinorVersion
        dll_name_rva,  # Name RVA
        1,  # Base ordinal
        count,  # NumberOfFunctions
        count,  # NumberOfNames
        edata_rva + funcs_off,  # AddressOfFunctions
        edata_rva + names_off,  # AddressOfNames
        edata_rva + ords_off,  # AddressOfNameOrdinals
    )
    for idx, func_rva in enumerate(func_rvas):
        struct.pack_into("<I", edata, funcs_off + idx * 4, func_rva)
    for idx, name_rva in enumerate(name_rvas):
        struct.pack_into("<I", edata, names_off + idx * 4, name_rva)
    for idx in range(count):
        struct.pack_into("<H", edata, ords_off + idx * 2, idx)
    edata[strings_off : strings_off + len(str_blob)] = str_blob

    edata_size = align_up(max(len(edata), 1), PAGE_SIZE)
    total_size = edata_rva + edata_size

    # Build PE headers (page 0).
    headers = bytearray(PAGE_SIZE)
    headers[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", headers, 0x3C, e_lfanew)
    headers[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"

    machine = 0x8664 if is64 else 0x014C
    opt_size = 0xF0 if is64 else 0xE0
    characteristics = 0x2022 if is64 else 0x2102
    struct.pack_into(
        "<HHIIIHH",
        headers,
        e_lfanew + 4,
        machine,
        2,  # NumberOfSections (.text, .edata)
        0x65000000,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        opt_size,
        characteristics,
    )

    opt_off = e_lfanew + 24
    if is64:
        struct.pack_into("<H", headers, opt_off + 0x00, 0x020B)  # PE32+
        struct.pack_into("<I", headers, opt_off + 0x10, text_rva)  # AddressOfEntryPoint
        struct.pack_into("<Q", headers, opt_off + 0x18, dll_base)  # ImageBase
        struct.pack_into("<I", headers, opt_off + 0x20, PAGE_SIZE)  # SectionAlignment
        struct.pack_into("<I", headers, opt_off + 0x24, 0x200)  # FileAlignment
        struct.pack_into("<I", headers, opt_off + 0x38, total_size)  # SizeOfImage
        struct.pack_into("<I", headers, opt_off + 0x3C, 0x400)  # SizeOfHeaders
        struct.pack_into("<H", headers, opt_off + 0x44, 3)  # Subsystem = CUI
        struct.pack_into("<I", headers, opt_off + 0x6C, 16)  # NumberOfRvaAndSizes
        # DataDirectory[0] = IMAGE_DIRECTORY_ENTRY_EXPORT at opt_off + 0x70
        struct.pack_into("<II", headers, opt_off + 0x70, edata_rva, len(edata))
    else:
        struct.pack_into("<H", headers, opt_off + 0x00, 0x010B)  # PE32
        struct.pack_into("<I", headers, opt_off + 0x10, text_rva)  # AddressOfEntryPoint
        struct.pack_into("<I", headers, opt_off + 0x1C, dll_base)  # ImageBase
        struct.pack_into("<I", headers, opt_off + 0x20, PAGE_SIZE)  # SectionAlignment
        struct.pack_into("<I", headers, opt_off + 0x24, 0x200)  # FileAlignment
        struct.pack_into("<I", headers, opt_off + 0x38, total_size)  # SizeOfImage
        struct.pack_into("<I", headers, opt_off + 0x3C, 0x400)  # SizeOfHeaders
        struct.pack_into("<H", headers, opt_off + 0x44, 3)  # Subsystem = CUI
        struct.pack_into("<I", headers, opt_off + 0x5C, 16)  # NumberOfRvaAndSizes
        # DataDirectory[0] = IMAGE_DIRECTORY_ENTRY_EXPORT at opt_off + 0x60
        struct.pack_into("<II", headers, opt_off + 0x60, edata_rva, len(edata))

    # Section headers (.text, .edata)
    sec_off = opt_off + opt_size
    headers[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", headers, sec_off + 8, text_size, text_rva, text_size, text_rva)
    struct.pack_into("<I", headers, sec_off + 36, 0x60000020)

    sec2_off = sec_off + 40
    headers[sec2_off : sec2_off + 8] = b".edata\x00\x00"
    struct.pack_into("<IIII", headers, sec2_off + 8, len(edata), edata_rva, edata_size, edata_rva)
    struct.pack_into("<I", headers, sec2_off + 36, 0x40000040)

    session.map_region(dll_base, total_size, name=dll_name, perm="rwx", kind="fake_dll")
    session.write_memory_raw(dll_base, bytes(headers))
    session.write_memory_raw(dll_base + edata_rva, bytes(edata))

    # Register stub trampolines in .text so any call to an export routes to ApiStubber.
    for idx, exp_name in enumerate(sorted_names):
        slot_va = dll_base + text_rva + idx * STUB_SLOT
        session.stubber.register_export_trampoline(
            exp_name,
            address=slot_va,
            library=dll_name,
        )

    full_path = f"C:\\Windows\\System32\\{dll_name}"
    return FakeDllInfo(
        name=dll_name,
        full_path=full_path,
        base=dll_base,
        size=total_size,
        export_dir_rva=edata_rva,
        exports=exports_map,
        ordinals=ordinals_map,
    )


def _write_list_links(
    session: EmulationSession,
    head_addr: int,
    node_addrs: list[int],
) -> None:
    """Link a circular doubly-linked Windows LIST_ENTRY list."""
    ptr_size = session.spec.ptr_size
    if not node_addrs:
        session.write_pointer(head_addr, head_addr)
        session.write_pointer(head_addr + ptr_size, head_addr)
        return
    chain = [head_addr] + node_addrs
    n = len(chain)
    for idx, addr in enumerate(chain):
        flink = chain[(idx + 1) % n]
        blink = chain[(idx - 1) % n]
        session.write_pointer(addr, flink)
        session.write_pointer(addr + ptr_size, blink)


def setup_windows_env(
    session: EmulationSession,
    *,
    dlls: dict[str, tuple[str, ...]] | None = None,
    image_name: str = "sample.exe",
) -> dict[str, Any]:
    """Initialize Windows TEB/PEB, PEB_LDR_DATA module lists, and fake DLL export tables."""
    if session.spec.name not in {"x86", "x64"}:
        raise EmuMcpError(
            f"Windows environment setup requires x86 or x64 architecture, got {session.spec.name}",
            code="unsupported_arch",
        )

    is64 = session.spec.name == "x64"
    ptr_size = session.spec.ptr_size
    if is64:
        session.abi = "win64"
    else:
        session.abi = "stdcall"

    # Ensure TEB, PEB, and LDR regions exist.
    session.map_region(WIN_TEB_BASE, PAGE_SIZE, name="teb", perm="rw", kind="teb")
    session.map_region(WIN_PEB_BASE, PAGE_SIZE, name="peb", perm="rw", kind="peb")
    session.map_region(WIN_LDR_BASE, WIN_LDR_SIZE, name="peb_ldr", perm="rw", kind="winenv")

    # Zero TEB/PEB/LDR cleanly before populating.
    session.write_memory_raw(WIN_TEB_BASE, b"\x00" * PAGE_SIZE)
    session.write_memory_raw(WIN_PEB_BASE, b"\x00" * PAGE_SIZE)
    session.write_memory_raw(WIN_LDR_BASE, b"\x00" * WIN_LDR_SIZE)

    stack_top = 0x000000007F000000 + session.stack_size
    stack_limit = 0x000000007F000000

    gdt_base: int | None = None
    if is64:
        session.write_memory_raw(WIN_TEB_BASE + 0x00, (0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x08, stack_top.to_bytes(8, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x10, stack_limit.to_bytes(8, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x30, WIN_TEB_BASE.to_bytes(8, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x40, (0x1337).to_bytes(8, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x48, (0x1338).to_bytes(8, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x60, WIN_PEB_BASE.to_bytes(8, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x68, (0).to_bytes(4, "little"))  # LastErrorValue
        session.uc.reg_write(UC_X86_REG_GS_BASE, WIN_TEB_BASE)
        try:
            session.uc.reg_write(UC_X86_REG_MSR, (0xC0000101, WIN_TEB_BASE))
        except Exception:
            pass
    else:
        session.write_memory_raw(WIN_TEB_BASE + 0x00, (0xFFFFFFFF).to_bytes(4, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x04, stack_top.to_bytes(4, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x08, stack_limit.to_bytes(4, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x18, WIN_TEB_BASE.to_bytes(4, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x20, (0x1337).to_bytes(4, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x24, (0x1338).to_bytes(4, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x30, WIN_PEB_BASE.to_bytes(4, "little"))
        session.write_memory_raw(WIN_TEB_BASE + 0x34, (0).to_bytes(4, "little"))  # LastErrorValue
        gdt_base = _setup_x86_gdt(session, WIN_TEB_BASE)

    # Populate PEB fields.
    ldr_addr = WIN_LDR_BASE
    if is64:
        session.write_memory_raw(WIN_PEB_BASE + 0x02, b"\x00")  # BeingDebugged = 0
        session.write_memory_raw(WIN_PEB_BASE + 0x10, session.image.image_base.to_bytes(8, "little"))
        session.write_memory_raw(WIN_PEB_BASE + 0x18, ldr_addr.to_bytes(8, "little"))
        session.write_memory_raw(WIN_PEB_BASE + 0x30, HEAP_BASE.to_bytes(8, "little"))
        session.write_memory_raw(WIN_PEB_BASE + 0xBC, (0).to_bytes(4, "little"))  # NtGlobalFlag = 0
    else:
        session.write_memory_raw(WIN_PEB_BASE + 0x02, b"\x00")  # BeingDebugged = 0
        session.write_memory_raw(WIN_PEB_BASE + 0x08, session.image.image_base.to_bytes(4, "little"))
        session.write_memory_raw(WIN_PEB_BASE + 0x0C, ldr_addr.to_bytes(4, "little"))
        session.write_memory_raw(WIN_PEB_BASE + 0x18, HEAP_BASE.to_bytes(4, "little"))
        session.write_memory_raw(WIN_PEB_BASE + 0x68, (0).to_bytes(4, "little"))  # NtGlobalFlag = 0

    # Build synthetic DLLs and register them with ApiStubber.
    dll_spec = dlls or DEFAULT_DLL_EXPORTS
    state = WindowsEnvState(
        arch=session.spec.name,
        teb_base=WIN_TEB_BASE,
        peb_base=WIN_PEB_BASE,
        ldr_base=ldr_addr,
        gdt_base=gdt_base,
    )

    dll_list: list[FakeDllInfo] = []
    for idx, (dll_name, exports) in enumerate(dll_spec.items()):
        dll_base = FAKE_DLL_BASE + idx * FAKE_DLL_STRIDE
        info = _build_fake_dll_image(session, dll_name, dll_base, exports)
        key = dll_name.lower()
        state.dlls[key] = info
        state.by_base[dll_base] = info
        dll_list.append(info)
        # Register both "kernel32.dll" and "kernel32" in stubber module table.
        session.stubber.register_module(dll_name, dll_base)

    # Populate PEB_LDR_DATA + LDR_DATA_TABLE_ENTRY nodes.
    if is64:
        session.write_memory_raw(ldr_addr + 0x00, (0x58).to_bytes(4, "little"))  # Length
        session.write_memory_raw(ldr_addr + 0x04, b"\x01")  # Initialized
        load_head = ldr_addr + 0x10
        mem_head = ldr_addr + 0x20
        init_head = ldr_addr + 0x30
        entry_size = 0x100
    else:
        session.write_memory_raw(ldr_addr + 0x00, (0x30).to_bytes(4, "little"))  # Length
        session.write_memory_raw(ldr_addr + 0x04, b"\x01")  # Initialized
        load_head = ldr_addr + 0x0C
        mem_head = ldr_addr + 0x14
        init_head = ldr_addr + 0x1C
        entry_size = 0x80

    # Module entries: index 0 is the main image, followed by the synthetic DLLs.
    module_records: list[tuple[str, str, int, int, int, bool]] = [
        (
            image_name,
            f"C:\\Users\\analyst\\{image_name}",
            session.image.image_base,
            session.image.entry,
            0x10000,
            False,  # EXE is not in InInitializationOrderModuleList
        )
    ]
    for info in dll_list:
        module_records.append(
            (info.name, info.full_path, info.base, info.base + 0x1000, info.size, True)
        )

    entry_cursor = ldr_addr + 0x100
    string_cursor = ldr_addr + 0x2000

    load_nodes: list[int] = []
    mem_nodes: list[int] = []
    init_nodes: list[int] = []

    def _alloc_unicode_string(text: str) -> tuple[int, int, int]:
        nonlocal string_cursor
        encoded = text.encode("utf-16le")
        buf = encoded + b"\x00\x00"
        addr = string_cursor
        session.write_memory_raw(addr, buf)
        string_cursor = (string_cursor + len(buf) + 7) & ~7
        return len(encoded), len(buf), addr

    for base_name, full_path, mod_base, mod_entry, mod_size, in_init_list in module_records:
        node = entry_cursor
        entry_cursor += entry_size

        full_len, full_max, full_buf = _alloc_unicode_string(full_path)
        base_len, base_max, base_buf = _alloc_unicode_string(base_name)

        if is64:
            load_nodes.append(node + 0x00)
            mem_nodes.append(node + 0x10)
            if in_init_list:
                init_nodes.append(node + 0x20)
            session.write_memory_raw(node + 0x30, mod_base.to_bytes(8, "little"))
            session.write_memory_raw(node + 0x38, mod_entry.to_bytes(8, "little"))
            session.write_memory_raw(node + 0x40, mod_size.to_bytes(4, "little"))
            # FullDllName (UNICODE_STRING at +0x48)
            session.write_memory_raw(node + 0x48, struct.pack("<HHIQ", full_len, full_max, 0, full_buf))
            # BaseDllName (UNICODE_STRING at +0x58)
            session.write_memory_raw(node + 0x58, struct.pack("<HHIQ", base_len, base_max, 0, base_buf))
        else:
            load_nodes.append(node + 0x00)
            mem_nodes.append(node + 0x08)
            if in_init_list:
                init_nodes.append(node + 0x10)
            session.write_memory_raw(node + 0x18, mod_base.to_bytes(4, "little"))
            session.write_memory_raw(node + 0x1C, mod_entry.to_bytes(4, "little"))
            session.write_memory_raw(node + 0x20, mod_size.to_bytes(4, "little"))
            # FullDllName (UNICODE_STRING at +0x24)
            session.write_memory_raw(node + 0x24, struct.pack("<HHI", full_len, full_max, full_buf))
            # BaseDllName (UNICODE_STRING at +0x2C)
            session.write_memory_raw(node + 0x2C, struct.pack("<HHI", base_len, base_max, base_buf))

    _write_list_links(session, load_head, load_nodes)
    _write_list_links(session, mem_head, mem_nodes)
    _write_list_links(session, init_head, init_nodes)

    session.win_env = state
    # Re-patch any already-loaded PE imports so IAT entries route through fake DLL trampolines.
    for imported in session.image.imports:
        stub = session.stubber.by_name.get(imported.name.lower())
        if stub is not None and imported.iat_address is not None:
            session.write_pointer(imported.iat_address, stub.address)

    return state.as_dict()
