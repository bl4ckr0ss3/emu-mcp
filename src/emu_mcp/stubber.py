"""API / import stubbing, Win32+CRT stub pack, heap simulation, and call logging."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from emu_mcp.arch import win64_arg_regs
from emu_mcp.errors import EmuMcpError, MemoryFault
from emu_mcp.util import hex_addr

if TYPE_CHECKING:
    from emu_mcp.session import EmulationSession

HEAP_BASE = 0x0000000050000000
HEAP_SIZE = 0x01000000
STUB_BASE = 0x0000000060000000
STUB_SIZE = 0x00020000
STUB_SLOT = 16

BUILTIN_STUBS = (
    # Memory
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualFree",
    "HeapAlloc",
    "HeapReAlloc",
    "HeapFree",
    "GetProcessHeap",
    "LocalAlloc",
    "GlobalAlloc",
    "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory",
    "RtlAllocateHeap",
    "malloc",
    "calloc",
    "realloc",
    "free",
    # Modules / Loader
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "GetProcAddress",
    # Strings / Memory ops
    "memcpy",
    "memmove",
    "memset",
    "strlen",
    "wcslen",
    "strcpy",
    "strncpy",
    "strcmp",
    "lstrlenA",
    "lstrlenW",
    "lstrcpyA",
    "RtlMoveMemory",
    "RtlZeroMemory",
    # Network / Process / Misc
    "InternetOpenA",
    "InternetOpenW",
    "InternetConnectA",
    "InternetOpenUrlA",
    "HttpOpenRequestA",
    "HttpSendRequestA",
    "InternetReadFile",
    "InternetCloseHandle",
    "WinHttpOpen",
    "WinHttpConnect",
    "WinHttpOpenRequest",
    "WinHttpSendRequest",
    "WinHttpCloseHandle",
    "WSAStartup",
    "WSACleanup",
    "socket",
    "connect",
    "send",
    "recv",
    "closesocket",
    "CreateProcessA",
    "CreateProcessW",
    "WinExec",
    "GetTickCount",
    "GetTickCount64",
    "Sleep",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "GetLastError",
    "SetLastError",
    "MessageBoxA",
    "MessageBoxW",
    "FindWindowA",
    "GetForegroundWindow",
    "RegOpenKeyExA",
    "RegQueryValueExA",
    "RegCloseKey",
    "OpenProcessToken",
    "CryptAcquireContextA",
)

BUILTIN_ARGC: dict[str, int] = {
    # Memory
    "virtualalloc": 4,
    "virtualallocex": 5,
    "virtualprotect": 4,
    "virtualfree": 3,
    "heapalloc": 3,
    "heaprealloc": 4,
    "heapfree": 3,
    "getprocessheap": 0,
    "localalloc": 2,
    "globalalloc": 2,
    "ntallocatevirtualmemory": 6,
    "ntprotectvirtualmemory": 5,
    "rtlallocateheap": 3,
    "malloc": 1,
    "calloc": 2,
    "realloc": 2,
    "free": 1,
    # Modules / Loader
    "loadlibrarya": 1,
    "loadlibraryw": 1,
    "loadlibraryexa": 3,
    "loadlibraryexw": 3,
    "getmodulehandlea": 1,
    "getmodulehandlew": 1,
    "getprocaddress": 2,
    # Strings / Memory ops
    "memcpy": 3,
    "memmove": 3,
    "memset": 3,
    "strlen": 1,
    "wcslen": 1,
    "strcpy": 2,
    "strncpy": 3,
    "strcmp": 2,
    "lstrlena": 1,
    "lstrlenw": 1,
    "lstrcpya": 2,
    "rtlmovememory": 3,
    "rtlzeromemory": 2,
    # Network / Process / Misc
    "internetopena": 5,
    "internetopenw": 5,
    "internetconnecta": 8,
    "internetopenurla": 6,
    "httpopenrequesta": 8,
    "httpsendrequesta": 5,
    "internetreadfile": 4,
    "internetclosehandle": 1,
    "winhttpopen": 5,
    "winhttpconnect": 4,
    "winhttpopenrequest": 7,
    "winhttpsendrequest": 7,
    "winhttpclosehandle": 1,
    "wsastartup": 2,
    "wsacleanup": 0,
    "socket": 3,
    "connect": 3,
    "send": 4,
    "recv": 4,
    "closesocket": 1,
    "createprocessa": 10,
    "createprocessw": 10,
    "winexec": 2,
    "gettickcount": 0,
    "gettickcount64": 0,
    "sleep": 1,
    "isdebuggerpresent": 0,
    "checkremotedebuggerpresent": 2,
    "getlasterror": 0,
    "setlasterror": 1,
    "messageboxa": 4,
    "messageboxw": 4,
    "findwindowa": 2,
    "getforegroundwindow": 0,
    "regopenkeyexa": 5,
    "regqueryvalueexa": 6,
    "regclosekey": 1,
    "openprocesstoken": 3,
    "cryptacquirecontexta": 5,
}

# CRT routines use cdecl (caller cleans stack on x86); Win32 APIs use stdcall.
CDECL_FUNCS: frozenset[str] = frozenset(
    {
        "malloc",
        "calloc",
        "realloc",
        "free",
        "memcpy",
        "memmove",
        "memset",
        "strlen",
        "wcslen",
        "strcpy",
        "strncpy",
        "strcmp",
    }
)


@dataclass
class HeapState:
    base: int = HEAP_BASE
    size: int = HEAP_SIZE
    bump: int = HEAP_BASE
    allocations: dict[int, int] = field(default_factory=dict)
    free_list: list[tuple[int, int]] = field(default_factory=list)

    def snapshot(self) -> dict[str, Any]:
        return {
            "base": self.base,
            "size": self.size,
            "bump": self.bump,
            "allocations": dict(self.allocations),
            "free_list": list(self.free_list),
        }

    def restore(self, state: dict[str, Any]) -> None:
        self.base = int(state["base"])
        self.size = int(state["size"])
        self.bump = int(state["bump"])
        self.allocations = {int(k): int(v) for k, v in state["allocations"].items()}
        self.free_list = [(int(a), int(b)) for a, b in state["free_list"]]


@dataclass
class Stub:
    name: str
    address: int
    kind: str
    return_value: int | None = None
    argc: int = 0
    library: str | None = None


@dataclass
class ApiCall:
    name: str
    address: int
    args: list[int]
    return_value: int
    pc: int
    caller_pc: int | None = None
    library: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "address": hex_addr(self.address),
            "args": [hex_addr(a) for a in self.args],
            "return_value": hex_addr(self.return_value),
            "pc": hex_addr(self.pc),
        }
        if self.caller_pc is not None:
            payload["caller_pc"] = hex_addr(self.caller_pc)
        if self.library:
            payload["library"] = self.library
        if self.details:
            payload["details"] = self.details
        return payload


class ApiStubber:
    def __init__(self, session: EmulationSession) -> None:
        self.session = session
        self.heap = HeapState()
        self.stubs: dict[int, Stub] = {}
        self.by_name: dict[str, Stub] = {}
        self.log: list[ApiCall] = []
        self.next_slot = STUB_BASE
        self.modules: dict[str, int] = {}
        self.next_module = 0x70000000
        self.last_error = 0
        self._tick_count = 0x100000
        self._next_handle = 0x1000
        self._next_socket = 0x200
        self._pending_details: dict[str, Any] = {}
        self._handlers: dict[str, Callable[[list[int]], int]] = {
            # Memory
            "virtualalloc": self._virtual_alloc,
            "virtualallocex": self._virtual_alloc_ex,
            "virtualprotect": self._virtual_protect,
            "virtualfree": self._virtual_free,
            "heapalloc": self._heap_alloc,
            "rtlallocateheap": self._heap_alloc,
            "heaprealloc": self._heap_realloc,
            "heapfree": self._heap_free,
            "getprocessheap": self._get_process_heap,
            "localalloc": self._local_alloc,
            "globalalloc": self._global_alloc,
            "ntallocatevirtualmemory": self._nt_allocate_virtual_memory,
            "ntprotectvirtualmemory": self._nt_protect_virtual_memory,
            "malloc": self._malloc,
            "calloc": self._calloc,
            "realloc": self._realloc,
            "free": self._free,
            # Modules / Loader
            "loadlibrarya": self._load_library,
            "loadlibraryw": self._load_library_w,
            "loadlibraryexa": self._load_library,
            "loadlibraryexw": self._load_library_w,
            "getmodulehandlea": self._get_module_handle_a,
            "getmodulehandlew": self._get_module_handle_w,
            "getprocaddress": self._get_proc_address,
            # Strings / Memory ops
            "memcpy": self._memcpy,
            "memmove": self._memcpy,
            "memset": self._memset,
            "strlen": self._strlen,
            "wcslen": self._wcslen,
            "strcpy": self._strcpy,
            "strncpy": self._strncpy,
            "strcmp": self._strcmp,
            "lstrlena": self._strlen,
            "lstrlenw": self._wcslen,
            "lstrcpya": self._strcpy,
            "rtlmovememory": self._rtl_move_memory,
            "rtlzeromemory": self._rtl_zero_memory,
            # Network / Process / Misc
            "internetopena": self._internet_open_a,
            "internetopenw": self._internet_open_w,
            "internetconnecta": self._internet_connect_a,
            "internetopenurla": self._internet_open_url_a,
            "httpopenrequesta": self._http_open_request_a,
            "httpsendrequesta": self._http_send_request_a,
            "internetreadfile": self._return_true,
            "internetclosehandle": self._return_true,
            "winhttpopen": self._winhttp_open,
            "winhttpconnect": self._winhttp_connect,
            "winhttpopenrequest": self._alloc_handle_handler,
            "winhttpsendrequest": self._return_true,
            "winhttpclosehandle": self._return_true,
            "wsastartup": self._wsa_startup,
            "wsacleanup": self._return_zero,
            "socket": self._socket,
            "connect": self._connect,
            "send": self._send_recv,
            "recv": self._return_zero,
            "closesocket": self._return_zero,
            "createprocessa": self._create_process_a,
            "createprocessw": self._create_process_w,
            "winexec": self._win_exec,
            "gettickcount": self._get_tick_count,
            "gettickcount64": self._get_tick_count,
            "sleep": self._sleep,
            "isdebuggerpresent": self._is_debugger_present,
            "checkremotedebuggerpresent": self._check_remote_debugger_present,
            "getlasterror": self._get_last_error,
            "setlasterror": self._set_last_error,
            "messageboxa": self._message_box_a,
            "messageboxw": self._message_box_w,
            "findwindowa": self._find_window_a,
            "getforegroundwindow": self._alloc_handle_handler,
            "regopenkeyexa": self._reg_open_key_ex_a,
            "regqueryvalueexa": self._return_zero,
            "regclosekey": self._return_zero,
            "openprocesstoken": self._return_true,
            "cryptacquirecontexta": self._return_true,
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "heap": self.heap.snapshot(),
            "next_slot": self.next_slot,
            "modules": dict(self.modules),
            "next_module": self.next_module,
            "last_error": self.last_error,
            "tick_count": self._tick_count,
            "next_handle": self._next_handle,
            "next_socket": self._next_socket,
            "log_len": len(self.log),
            "stubs": {
                addr: {
                    "name": stub.name,
                    "kind": stub.kind,
                    "return_value": stub.return_value,
                    "argc": stub.argc,
                    "library": stub.library,
                }
                for addr, stub in self.stubs.items()
            },
        }

    def restore(self, state: dict[str, Any]) -> None:
        self.heap.restore(state["heap"])
        self.next_slot = int(state["next_slot"])
        self.modules = dict(state["modules"])
        self.next_module = int(state["next_module"])
        self.last_error = int(state.get("last_error", 0))
        self._tick_count = int(state.get("tick_count", 0x100000))
        self._next_handle = int(state.get("next_handle", 0x1000))
        self._next_socket = int(state.get("next_socket", 0x200))
        self.log = self.log[: int(state["log_len"])]

    def ensure_runtime_maps(self) -> None:
        self.session.map_region(HEAP_BASE, HEAP_SIZE, name="heap", perm="rw", kind="heap")
        self.session.map_region(STUB_BASE, STUB_SIZE, name="stubs", perm="rwx", kind="stub")
        self.heap.bump = HEAP_BASE + 0x40

    def _ret_bytes_for(self, name: str, argc: int) -> bytes:
        key = name.lower()
        if (
            self.session.spec.name == "x86"
            and self.session.abi == "stdcall"
            and argc > 0
            and key not in CDECL_FUNCS
        ):
            return struct.pack("<BH", 0xC2, (argc * 4) & 0xFFFF)
        return self.session.spec.ret_insn

    def allocate_stub_slot(self, *, ret_bytes: bytes | None = None) -> int:
        if self.next_slot + STUB_SLOT > STUB_BASE + STUB_SIZE:
            raise EmuMcpError("Stub table is full", code="stub_error")
        addr = self.next_slot
        self.next_slot += STUB_SLOT
        insn = ret_bytes or self.session.spec.ret_insn
        pad = insn + self.session.spec.nop_insn * 8
        self.session.write_memory_raw(addr, pad[:STUB_SLOT])
        return addr

    def register_module(self, name: str, base: int) -> None:
        key = name.strip().lower()
        if not key:
            return
        self.modules[key] = base
        if key.endswith(".dll"):
            self.modules[key[:-4]] = base

    def register_export_trampoline(
        self,
        name: str,
        *,
        address: int,
        library: str,
        argc: int = 0,
    ) -> Stub:
        """Bind a fake DLL export trampoline slot without displacing sibling DLL exports."""
        key = name.lower()
        effective_argc = argc if argc > 0 else BUILTIN_ARGC.get(key, 0)
        ret_bytes = self._ret_bytes_for(name, effective_argc)
        pad = ret_bytes + self.session.spec.nop_insn * 8
        self.session.write_memory_raw(address, pad[:STUB_SLOT])
        kind = "builtin" if key in self._handlers else "return"
        ret_val = None if kind == "builtin" else 0
        stub = Stub(
            name=name,
            address=address,
            kind=kind,
            return_value=ret_val,
            argc=effective_argc,
            library=library,
        )
        self.stubs[address] = stub
        # Prefer primary DLLs (kernel32/msvcrt/ntdll/wininet/etc.) over kernelbase for by_name lookup.
        existing = self.by_name.get(key)
        if existing is None or (existing.library or "").lower() == "kernelbase.dll":
            self.by_name[key] = stub
        elif library.lower() == "kernel32.dll" and (existing.library or "").lower() != "kernel32.dll":
            self.by_name[key] = stub
        elif library.lower() == "msvcrt.dll" and key in CDECL_FUNCS:
            self.by_name[key] = stub
        return stub

    def install(
        self,
        name: str,
        *,
        address: int | None = None,
        return_value: int | None = None,
        argc: int = 0,
        library: str | None = None,
        patch_pointer: int | None = None,
    ) -> Stub:
        key = name.lower()
        if argc <= 0:
            argc = BUILTIN_ARGC.get(key, 0)
        existing = self.by_name.get(key)
        if address is None and existing is not None:
            if return_value is not None or key not in self._handlers:
                existing.kind = "return"
                existing.return_value = 0 if return_value is None else return_value
            else:
                existing.kind = "builtin"
                existing.return_value = None
            if argc:
                existing.argc = argc
            if library:
                existing.library = library
            if patch_pointer is not None:
                self.session.write_pointer(patch_pointer, existing.address)
            self._patch_imports(name, existing.address)
            return existing
        ret_bytes = self._ret_bytes_for(name, argc)
        slot = address if address is not None else self.allocate_stub_slot(ret_bytes=ret_bytes)
        if address is not None and not self.session.is_mapped(slot):
            self.session.map_region(slot, STUB_SLOT, name=f"stub:{name}", perm="rwx", kind="stub")
        if address is not None:
            self.session.write_memory_raw(slot, ret_bytes)
        kind = "builtin" if key in self._handlers and return_value is None else "return"
        if return_value is None and key not in self._handlers:
            return_value = 0
            kind = "return"
        stub = Stub(name=name, address=slot, kind=kind, return_value=return_value, argc=argc, library=library)
        if existing is not None and existing.address != slot and STUB_BASE <= existing.address < STUB_BASE + STUB_SIZE:
            self.stubs.pop(existing.address, None)
        self.stubs[slot] = stub
        self.by_name[key] = stub
        if patch_pointer is not None:
            self.session.write_pointer(patch_pointer, slot)
        self._patch_imports(name, slot)
        return stub

    def _patch_imports(self, name: str, stub_address: int) -> None:
        for imported in self.session.image.imports:
            if imported.name.lower() == name.lower() and imported.iat_address is not None:
                self.session.write_pointer(imported.iat_address, stub_address)

    def install_imports(self) -> list[dict[str, Any]]:
        installed = []
        for imported in self.session.image.imports:
            stub = self.install(
                imported.name,
                library=imported.library,
                patch_pointer=imported.iat_address,
            )
            installed.append(
                {
                    "name": imported.name,
                    "stub": hex_addr(stub.address),
                    "iat": hex_addr(imported.iat_address) if imported.iat_address is not None else None,
                    "library": imported.library,
                }
            )
        return installed

    def _caller_pc(self) -> int | None:
        try:
            if self.session.spec.name in {"x86", "x64"}:
                sp = self.session.read_register(self.session.spec.sp)
                return self.session.read_pointer(sp)
            if self.session.spec.lr:
                return self.session.read_register(self.session.spec.lr)
        except Exception:
            return None
        return None

    def handle_if_stub(self, address: int) -> bool:
        stub = self.stubs.get(address)
        if stub is None:
            return False
        arg_count = max(stub.argc, 4)
        try:
            args = self.session.read_call_args(arg_count)
        except MemoryFault:
            args = self.session.read_call_args(min(stub.argc, 4)) if stub.argc else []
        caller = self._caller_pc()
        self._pending_details = {}
        if stub.kind == "builtin":
            handler = self._handlers[stub.name.lower()]
            result = handler(args)
        else:
            result = int(stub.return_value or 0)
        self.session.write_register(self.session.spec.ret, result)
        logged_argc = stub.argc if stub.argc > 0 else min(len(args), 4)
        if stub.argc == 0 and stub.name.lower() in BUILTIN_ARGC:
            logged_args: list[int] = []
        else:
            logged_args = args[:logged_argc]
        self.log.append(
            ApiCall(
                name=stub.name,
                address=address,
                args=logged_args,
                return_value=result,
                pc=address,
                caller_pc=caller,
                library=stub.library,
                details=dict(self._pending_details),
            )
        )
        self._pending_details = {}
        return True

    # --- heap helpers -----------------------------------------------------
    def alloc(self, size: int, *, zero: bool = False, align: int = 16) -> int:
        size = max(int(size), 1)
        aligned = (size + align - 1) & ~(align - 1)
        for index, (addr, free_size) in enumerate(self.heap.free_list):
            if free_size >= aligned and (addr % align) == 0:
                self.heap.free_list.pop(index)
                leftover = free_size - aligned
                if leftover >= 16:
                    self.heap.free_list.append((addr + aligned, leftover))
                self.heap.allocations[addr] = aligned
                if zero:
                    self.session.write_memory_raw(addr, b"\x00" * aligned)
                return addr
        addr = (self.heap.bump + align - 1) & ~(align - 1)
        if addr + aligned > self.heap.base + self.heap.size:
            raise EmuMcpError("Emulated heap exhausted", code="heap_exhausted")
        self.heap.bump = addr + aligned
        self.heap.allocations[addr] = aligned
        if zero:
            self.session.write_memory_raw(addr, b"\x00" * aligned)
        return addr

    def free(self, addr: int) -> int:
        if addr == 0:
            return 1
        size = self.heap.allocations.pop(addr, None)
        if size is None:
            return 0
        self.heap.free_list.append((addr, size))
        return 1

    def _next_synthetic_handle(self) -> int:
        self._next_handle += 4
        return self._next_handle

    # --- string readers ---------------------------------------------------
    def _read_cstr(self, addr: int, max_len: int = 512) -> str:
        if addr == 0:
            return ""
        data = bytearray()
        try:
            for i in range(max_len):
                byte = self.session.read_memory_raw(addr + i, 1)[0]
                if byte == 0:
                    break
                data.append(byte)
        except MemoryFault:
            pass
        return data.decode("utf-8", errors="replace")

    def _read_wstr(self, addr: int, max_chars: int = 512) -> str:
        if addr == 0:
            return ""
        chars: list[str] = []
        try:
            for i in range(max_chars):
                raw = self.session.read_memory_raw(addr + i * 2, 2)
                code = int.from_bytes(raw, "little")
                if code == 0:
                    break
                chars.append(chr(code))
        except MemoryFault:
            pass
        return "".join(chars)

    # --- memory API handlers ----------------------------------------------
    def _malloc(self, args: list[int]) -> int:
        return self.alloc(args[0] if args else 0)

    def _calloc(self, args: list[int]) -> int:
        nmemb = args[0] if args else 0
        size = args[1] if len(args) > 1 else 0
        return self.alloc(nmemb * size, zero=True)

    def _realloc(self, args: list[int]) -> int:
        ptr = args[0] if args else 0
        new_size = args[1] if len(args) > 1 else 0
        if ptr == 0:
            return self.alloc(new_size)
        if new_size == 0:
            self.free(ptr)
            return 0
        old_size = self.heap.allocations.get(ptr, new_size)
        new_ptr = self.alloc(new_size)
        copy_len = min(old_size, new_size)
        if copy_len > 0:
            try:
                old_data = self.session.read_memory_raw(ptr, copy_len)
                self.session.write_memory_raw(new_ptr, old_data)
            except MemoryFault:
                pass
        self.free(ptr)
        return new_ptr

    def _free(self, args: list[int]) -> int:
        self.free(args[0] if args else 0)
        return 0

    def _heap_alloc(self, args: list[int]) -> int:
        flags = args[1] if len(args) > 1 else 0
        size = args[2] if len(args) > 2 else 0
        zero = bool(flags & 0x8)
        return self.alloc(size, zero=zero)

    def _heap_realloc(self, args: list[int]) -> int:
        flags = args[1] if len(args) > 1 else 0
        ptr = args[2] if len(args) > 2 else 0
        new_size = args[3] if len(args) > 3 else 0
        zero = bool(flags & 0x8)
        if ptr == 0:
            return self.alloc(new_size, zero=zero)
        old_size = self.heap.allocations.get(ptr, new_size)
        new_ptr = self.alloc(new_size, zero=zero)
        copy_len = min(old_size, new_size)
        if copy_len > 0:
            try:
                self.session.write_memory_raw(new_ptr, self.session.read_memory_raw(ptr, copy_len))
            except MemoryFault:
                pass
        self.free(ptr)
        return new_ptr

    def _heap_free(self, args: list[int]) -> int:
        return self.free(args[2] if len(args) > 2 else 0)

    def _get_process_heap(self, args: list[int]) -> int:
        return HEAP_BASE

    def _local_alloc(self, args: list[int]) -> int:
        flags = args[0] if args else 0
        size = args[1] if len(args) > 1 else 0
        return self.alloc(size, zero=bool(flags & 0x40))

    def _global_alloc(self, args: list[int]) -> int:
        flags = args[0] if args else 0
        size = args[1] if len(args) > 1 else 0
        return self.alloc(size, zero=bool(flags & 0x40))

    def _virtual_alloc(self, args: list[int]) -> int:
        size = args[1] if len(args) > 1 else 0x1000
        size = max(size, 0x1000)
        addr = self.alloc(size, zero=True, align=0x1000)
        self._pending_details = {"dwSize": size, "flProtect": hex_addr(args[3]) if len(args) > 3 else "0x0"}
        return addr

    def _virtual_alloc_ex(self, args: list[int]) -> int:
        size = args[2] if len(args) > 2 else 0x1000
        size = max(size, 0x1000)
        addr = self.alloc(size, zero=True, align=0x1000)
        self._pending_details = {"dwSize": size, "flProtect": hex_addr(args[4]) if len(args) > 4 else "0x0"}
        return addr

    def _virtual_protect(self, args: list[int]) -> int:
        old_prot_ptr = args[3] if len(args) > 3 else 0
        if old_prot_ptr:
            try:
                self.session.write_memory_raw(old_prot_ptr, (0x04).to_bytes(4, "little"))
            except MemoryFault:
                pass
        self._pending_details = {
            "lpAddress": hex_addr(args[0]) if args else "0x0",
            "dwSize": args[1] if len(args) > 1 else 0,
            "flNewProtect": hex_addr(args[2]) if len(args) > 2 else "0x0",
        }
        return 1

    def _virtual_free(self, args: list[int]) -> int:
        return self.free(args[0] if args else 0)

    def _nt_allocate_virtual_memory(self, args: list[int]) -> int:
        base_ptr = args[1] if len(args) > 1 else 0
        size_ptr = args[3] if len(args) > 3 else 0
        req_size = 0x1000
        if size_ptr:
            try:
                req_size = max(self.session.read_pointer(size_ptr), 0x1000)
            except MemoryFault:
                req_size = 0x1000
        allocated = self.alloc(req_size, zero=True, align=0x1000)
        if base_ptr:
            self.session.write_pointer(base_ptr, allocated)
        if size_ptr:
            self.session.write_pointer(size_ptr, (req_size + 0xFFF) & ~0xFFF)
        self._pending_details = {"allocated": hex_addr(allocated), "size": req_size}
        return 0  # STATUS_SUCCESS

    def _nt_protect_virtual_memory(self, args: list[int]) -> int:
        old_ptr = args[4] if len(args) > 4 else 0
        if old_ptr:
            try:
                self.session.write_memory_raw(old_ptr, (0x04).to_bytes(4, "little"))
            except MemoryFault:
                pass
        return 0  # STATUS_SUCCESS

    # --- string / memory op handlers --------------------------------------
    def _memcpy(self, args: list[int]) -> int:
        dst, src, n = args[0], args[1], args[2]
        if n > 0:
            data = self.session.read_memory_raw(src, n)
            self.session.write_memory_raw(dst, data)
        return dst

    def _memset(self, args: list[int]) -> int:
        dst, value, n = args[0], args[1] & 0xFF, args[2]
        if n > 0:
            self.session.write_memory_raw(dst, bytes([value]) * n)
        return dst

    def _rtl_move_memory(self, args: list[int]) -> int:
        dst, src, n = args[0], args[1], args[2]
        if n > 0:
            data = self.session.read_memory_raw(src, n)
            self.session.write_memory_raw(dst, data)
        return 0

    def _rtl_zero_memory(self, args: list[int]) -> int:
        dst, n = args[0], args[1]
        if n > 0:
            self.session.write_memory_raw(dst, b"\x00" * n)
        return 0

    def _strlen(self, args: list[int]) -> int:
        addr = args[0] if args else 0
        if addr == 0:
            return 0
        length = 0
        while length < 0x100000:
            byte = self.session.read_memory_raw(addr + length, 1)[0]
            if byte == 0:
                return length
            length += 1
        return length

    def _wcslen(self, args: list[int]) -> int:
        addr = args[0] if args else 0
        if addr == 0:
            return 0
        length = 0
        while length < 0x100000:
            word = int.from_bytes(self.session.read_memory_raw(addr + length * 2, 2), "little")
            if word == 0:
                return length
            length += 1
        return length

    def _strcpy(self, args: list[int]) -> int:
        dst, src = args[0], args[1]
        length = self._strlen([src])
        data = self.session.read_memory_raw(src, length + 1)
        self.session.write_memory_raw(dst, data)
        return dst

    def _strncpy(self, args: list[int]) -> int:
        dst, src, n = args[0], args[1], args[2]
        out = bytearray()
        for i in range(n):
            byte = self.session.read_memory_raw(src + i, 1)[0]
            out.append(byte)
            if byte == 0:
                out.extend(b"\x00" * (n - len(out)))
                break
        if out:
            self.session.write_memory_raw(dst, bytes(out[:n]))
        return dst

    def _strcmp(self, args: list[int]) -> int:
        a = self._read_cstr(args[0])
        b = self._read_cstr(args[1])
        if a == b:
            return 0
        if a < b:
            return (1 << self.session.spec.bits) - 1
        return 1

    # --- loader / module handlers -----------------------------------------
    def _normalize_module_name(self, raw_name: str) -> str:
        text = raw_name.strip().replace("/", "\\")
        if "\\" in text:
            text = text.rsplit("\\", 1)[-1]
        return text.lower()

    def _module_handle(self, name: str) -> int:
        key = self._normalize_module_name(name) or "module"
        if key in self.modules:
            return self.modules[key]
        if not key.endswith(".dll") and f"{key}.dll" in self.modules:
            return self.modules[f"{key}.dll"]
        handle = self.next_module
        self.next_module += 0x10000
        self.register_module(key, handle)
        return handle

    def _load_library(self, args: list[int]) -> int:
        name = self._read_cstr(args[0] if args else 0)
        self._pending_details = {"lpLibFileName": name}
        return self._module_handle(name)

    def _load_library_w(self, args: list[int]) -> int:
        name = self._read_wstr(args[0] if args else 0)
        self._pending_details = {"lpLibFileName": name}
        return self._module_handle(name)

    def _get_module_handle_a(self, args: list[int]) -> int:
        ptr = args[0] if args else 0
        if ptr == 0:
            self._pending_details = {"lpModuleName": None}
            return self.session.image.image_base
        name = self._read_cstr(ptr)
        self._pending_details = {"lpModuleName": name}
        return self._module_handle(name)

    def _get_module_handle_w(self, args: list[int]) -> int:
        ptr = args[0] if args else 0
        if ptr == 0:
            self._pending_details = {"lpModuleName": None}
            return self.session.image.image_base
        name = self._read_wstr(ptr)
        self._pending_details = {"lpModuleName": name}
        return self._module_handle(name)

    def _resolve_pe_export_in_memory(self, module_base: int, target: str | int) -> int | None:
        """Walk an in-memory PE IMAGE_EXPORT_DIRECTORY to resolve an export dynamically."""
        try:
            if self.session.read_memory_raw(module_base, 2) != b"MZ":
                return None
            e_lfanew = int.from_bytes(self.session.read_memory_raw(module_base + 0x3C, 4), "little")
            if self.session.read_memory_raw(module_base + e_lfanew, 4) != b"PE\x00\x00":
                return None
            magic = int.from_bytes(self.session.read_memory_raw(module_base + e_lfanew + 24, 2), "little")
            dir_off = 0x70 if magic == 0x020B else 0x60 if magic == 0x010B else None
            if dir_off is None:
                return None
            exp_rva = int.from_bytes(
                self.session.read_memory_raw(module_base + e_lfanew + 24 + dir_off, 4), "little"
            )
            if exp_rva == 0:
                return None
            exp_va = module_base + exp_rva
            hdr = self.session.read_memory_raw(exp_va, 40)
            ord_base, num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIIII", hdr, 16)
            if isinstance(target, int):
                idx = target - ord_base
                if 0 <= idx < num_funcs:
                    fn_rva = int.from_bytes(
                        self.session.read_memory_raw(module_base + funcs_rva + idx * 4, 4), "little"
                    )
                    return module_base + fn_rva if fn_rva else None
                return None
            needle = target.lower()
            for i in range(min(num_names, 4096)):
                name_rva = int.from_bytes(
                    self.session.read_memory_raw(module_base + names_rva + i * 4, 4), "little"
                )
                exp_name = self._read_cstr(module_base + name_rva)
                if exp_name.lower() == needle:
                    ord_idx = int.from_bytes(
                        self.session.read_memory_raw(module_base + ords_rva + i * 2, 2), "little"
                    )
                    fn_rva = int.from_bytes(
                        self.session.read_memory_raw(module_base + funcs_rva + ord_idx * 4, 4), "little"
                    )
                    return module_base + fn_rva if fn_rva else None
        except MemoryFault:
            return None
        return None

    def _get_proc_address(self, args: list[int]) -> int:
        hmod = args[0] if args else 0
        proc = args[1] if len(args) > 1 else 0
        if proc < 0x10000:
            target: str | int = proc
            name = f"ordinal_{proc}"
        else:
            name = self._read_cstr(proc)
            target = name
        self._pending_details = {"hModule": hex_addr(hmod), "lpProcName": name}

        # 1. Resolve against fake DLL export tables (WinEnv) if available.
        win_env = getattr(self.session, "win_env", None)
        if win_env is not None and hmod:
            resolved = win_env.resolve_export(hmod, target)
            if resolved is not None:
                return resolved

        # 2. Dynamically parse an in-memory PE export directory at hModule.
        if hmod:
            resolved = self._resolve_pe_export_in_memory(hmod, target)
            if resolved is not None:
                return resolved

        # 3. Fallback to installed stub table or dynamically synthesize one.
        existing = self.by_name.get(name.lower())
        if existing:
            return existing.address
        stub = self.install(name or "unknown_proc", return_value=0)
        return stub.address

    # --- network / process / misc handlers --------------------------------
    def _return_zero(self, args: list[int]) -> int:
        return 0

    def _return_true(self, args: list[int]) -> int:
        return 1

    def _alloc_handle_handler(self, args: list[int]) -> int:
        return self._next_synthetic_handle()

    def _internet_open_a(self, args: list[int]) -> int:
        self._pending_details = {
            "lpszAgent": self._read_cstr(args[0] if args else 0),
            "dwAccessType": args[1] if len(args) > 1 else 0,
        }
        return self._next_synthetic_handle()

    def _internet_open_w(self, args: list[int]) -> int:
        self._pending_details = {
            "lpszAgent": self._read_wstr(args[0] if args else 0),
            "dwAccessType": args[1] if len(args) > 1 else 0,
        }
        return self._next_synthetic_handle()

    def _internet_connect_a(self, args: list[int]) -> int:
        self._pending_details = {
            "lpszServerName": self._read_cstr(args[1] if len(args) > 1 else 0),
            "nServerPort": args[2] if len(args) > 2 else 0,
        }
        return self._next_synthetic_handle()

    def _internet_open_url_a(self, args: list[int]) -> int:
        self._pending_details = {
            "lpszUrl": self._read_cstr(args[1] if len(args) > 1 else 0),
        }
        return self._next_synthetic_handle()

    def _http_open_request_a(self, args: list[int]) -> int:
        self._pending_details = {
            "lpszVerb": self._read_cstr(args[1] if len(args) > 1 else 0) or "GET",
            "lpszObjectName": self._read_cstr(args[2] if len(args) > 2 else 0),
        }
        return self._next_synthetic_handle()

    def _http_send_request_a(self, args: list[int]) -> int:
        headers = self._read_cstr(args[1] if len(args) > 1 else 0)
        if headers:
            self._pending_details = {"lpszHeaders": headers}
        return 1

    def _winhttp_open(self, args: list[int]) -> int:
        self._pending_details = {
            "pszAgentW": self._read_wstr(args[0] if args else 0),
        }
        return self._next_synthetic_handle()

    def _winhttp_connect(self, args: list[int]) -> int:
        self._pending_details = {
            "pswzServerName": self._read_wstr(args[1] if len(args) > 1 else 0),
            "nServerPort": args[2] if len(args) > 2 else 0,
        }
        return self._next_synthetic_handle()

    def _wsa_startup(self, args: list[int]) -> int:
        ver = args[0] & 0xFFFF if args else 0x0202
        wsa_ptr = args[1] if len(args) > 1 else 0
        if wsa_ptr:
            try:
                self.session.write_memory_raw(wsa_ptr, struct.pack("<HH", ver, ver))
            except MemoryFault:
                pass
        return 0

    def _socket(self, args: list[int]) -> int:
        self._next_socket += 4
        self._pending_details = {
            "af": args[0] if args else 0,
            "type": args[1] if len(args) > 1 else 0,
            "protocol": args[2] if len(args) > 2 else 0,
        }
        return self._next_socket

    def _connect(self, args: list[int]) -> int:
        sockaddr = args[1] if len(args) > 1 else 0
        if sockaddr:
            try:
                raw = self.session.read_memory_raw(sockaddr, 8)
                family, port = struct.unpack("<HH", raw[:4])
                port = ((port & 0xFF) << 8) | (port >> 8)
                if family == 2:  # AF_INET
                    ip = ".".join(str(b) for b in raw[4:8])
                    self._pending_details = {"address": f"{ip}:{port}"}
            except MemoryFault:
                pass
        return 0

    def _send_recv(self, args: list[int]) -> int:
        return args[2] if len(args) > 2 else 0

    def _create_process_a(self, args: list[int]) -> int:
        app = self._read_cstr(args[0] if args else 0)
        cmd = self._read_cstr(args[1] if len(args) > 1 else 0)
        self._pending_details = {"lpApplicationName": app, "lpCommandLine": cmd}
        pi_ptr = args[9] if len(args) > 9 else 0
        if pi_ptr:
            try:
                proc_h = self._next_synthetic_handle()
                thread_h = self._next_synthetic_handle()
                self.session.write_pointer(pi_ptr, proc_h)
                self.session.write_pointer(pi_ptr + self.session.spec.ptr_size, thread_h)
            except MemoryFault:
                pass
        return 1

    def _create_process_w(self, args: list[int]) -> int:
        app = self._read_wstr(args[0] if args else 0)
        cmd = self._read_wstr(args[1] if len(args) > 1 else 0)
        self._pending_details = {"lpApplicationName": app, "lpCommandLine": cmd}
        return 1

    def _win_exec(self, args: list[int]) -> int:
        cmd = self._read_cstr(args[0] if args else 0)
        show = args[1] if len(args) > 1 else 0
        self._pending_details = {"lpCmdLine": cmd, "uCmdShow": show}
        return 33  # > 31 indicates success per WinExec specification

    def _get_tick_count(self, args: list[int]) -> int:
        self._tick_count += 1000
        return self._tick_count

    def _sleep(self, args: list[int]) -> int:
        ms = args[0] if args else 0
        self._tick_count += ms
        self._pending_details = {"dwMilliseconds": ms}
        return 0

    def _is_debugger_present(self, args: list[int]) -> int:
        return 0

    def _check_remote_debugger_present(self, args: list[int]) -> int:
        out_ptr = args[1] if len(args) > 1 else 0
        if out_ptr:
            try:
                self.session.write_memory_raw(out_ptr, (0).to_bytes(4, "little"))
            except MemoryFault:
                pass
        return 1

    def _get_last_error(self, args: list[int]) -> int:
        return self.last_error

    def _set_last_error(self, args: list[int]) -> int:
        self.last_error = (args[0] if args else 0) & 0xFFFFFFFF
        win_env = getattr(self.session, "win_env", None)
        if win_env is not None:
            off = 0x68 if self.session.spec.name == "x64" else 0x34
            try:
                self.session.write_memory_raw(win_env.teb_base + off, self.last_error.to_bytes(4, "little"))
            except MemoryFault:
                pass
        return 0

    def _message_box_a(self, args: list[int]) -> int:
        self._pending_details = {
            "lpText": self._read_cstr(args[1] if len(args) > 1 else 0),
            "lpCaption": self._read_cstr(args[2] if len(args) > 2 else 0),
        }
        return 1  # IDOK

    def _message_box_w(self, args: list[int]) -> int:
        self._pending_details = {
            "lpText": self._read_wstr(args[1] if len(args) > 1 else 0),
            "lpCaption": self._read_wstr(args[2] if len(args) > 2 else 0),
        }
        return 1

    def _find_window_a(self, args: list[int]) -> int:
        self._pending_details = {
            "lpClassName": self._read_cstr(args[0] if args else 0),
            "lpWindowName": self._read_cstr(args[1] if len(args) > 1 else 0),
        }
        return 0

    def _reg_open_key_ex_a(self, args: list[int]) -> int:
        subkey = self._read_cstr(args[1] if len(args) > 1 else 0)
        self._pending_details = {"lpSubKey": subkey}
        out_ptr = args[4] if len(args) > 4 else 0
        if out_ptr:
            try:
                self.session.write_pointer(out_ptr, self._next_synthetic_handle())
            except MemoryFault:
                pass
        return 0  # ERROR_SUCCESS

    def list_stubs(self) -> list[dict[str, Any]]:
        return [
            {
                "name": stub.name,
                "address": hex_addr(stub.address),
                "kind": stub.kind,
                "return_value": None if stub.return_value is None else hex_addr(stub.return_value),
                "library": stub.library,
            }
            for stub in self.stubs.values()
        ]

    def get_log(self) -> list[dict[str, Any]]:
        return [entry.as_dict() for entry in self.log]


def abi_arg_registers(session: EmulationSession) -> tuple[str, ...]:
    if session.abi == "win64":
        return win64_arg_regs()
    return session.spec.arg_regs
