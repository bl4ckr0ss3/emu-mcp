"""API / import stubbing, heap simulation, and call logging."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from emu_mcp.arch import win64_arg_regs
from emu_mcp.errors import EmuMcpError
from emu_mcp.util import hex_addr, hex_bytes

if TYPE_CHECKING:
    from emu_mcp.session import EmulationSession

HEAP_BASE = 0x0000000050000000
HEAP_SIZE = 0x01000000
STUB_BASE = 0x0000000060000000
STUB_SIZE = 0x00010000
STUB_SLOT = 16

BUILTIN_STUBS = (
    "VirtualAlloc",
    "VirtualFree",
    "HeapAlloc",
    "malloc",
    "calloc",
    "free",
    "memcpy",
    "memset",
    "strlen",
    "GetProcAddress",
    "LoadLibraryA",
    "LoadLibraryW",
)

BUILTIN_ARGC = {
    "virtualalloc": 4,
    "virtualfree": 3,
    "heapalloc": 3,
    "malloc": 1,
    "calloc": 2,
    "free": 1,
    "memcpy": 3,
    "memset": 3,
    "strlen": 1,
    "getprocaddress": 2,
    "loadlibrarya": 1,
    "loadlibraryw": 1,
}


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

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "address": hex_addr(self.address),
            "args": [hex_addr(a) for a in self.args],
            "return_value": hex_addr(self.return_value),
            "pc": hex_addr(self.pc),
        }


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
        self._handlers: dict[str, Callable[[list[int]], int]] = {
            "virtualalloc": self._virtual_alloc,
            "virtualfree": self._virtual_free,
            "heapalloc": self._heap_alloc,
            "malloc": self._malloc,
            "calloc": self._calloc,
            "free": self._free,
            "memcpy": self._memcpy,
            "memset": self._memset,
            "strlen": self._strlen,
            "getprocaddress": self._get_proc_address,
            "loadlibrarya": self._load_library,
            "loadlibraryw": self._load_library_w,
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "heap": self.heap.snapshot(),
            "next_slot": self.next_slot,
            "modules": dict(self.modules),
            "next_module": self.next_module,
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
        self.log = self.log[: int(state["log_len"])]

    def ensure_runtime_maps(self) -> None:
        self.session.map_region(HEAP_BASE, HEAP_SIZE, name="heap", perm="rw", kind="heap")
        self.session.map_region(STUB_BASE, STUB_SIZE, name="stubs", perm="rwx", kind="stub")
        self.heap.bump = HEAP_BASE + 0x40

    def allocate_stub_slot(self) -> int:
        if self.next_slot + STUB_SLOT > STUB_BASE + STUB_SIZE:
            raise EmuMcpError("Stub table is full", code="stub_error")
        addr = self.next_slot
        self.next_slot += STUB_SLOT
        insn = self.session.spec.ret_insn
        pad = insn + self.session.spec.nop_insn * 8
        self.session.write_memory_raw(addr, pad[:STUB_SLOT])
        return addr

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
        slot = address if address is not None else self.allocate_stub_slot()
        if address is not None and not self.session.is_mapped(slot):
            self.session.map_region(slot, STUB_SLOT, name=f"stub:{name}", perm="rwx", kind="stub")
        if address is not None:
            insn = self.session.spec.ret_insn
            self.session.write_memory_raw(slot, insn)
        kind = "builtin" if key in self._handlers and return_value is None else "return"
        if return_value is None and key not in self._handlers:
            return_value = 0
            kind = "return"
        stub = Stub(name=name, address=slot, kind=kind, return_value=return_value, argc=argc, library=library)
        if existing is not None and existing.address != slot:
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

    def handle_if_stub(self, address: int) -> bool:
        stub = self.stubs.get(address)
        if stub is None:
            return False
        args = self.session.read_call_args(max(stub.argc, 4))
        if stub.kind == "builtin":
            handler = self._handlers[stub.name.lower()]
            result = handler(args)
        else:
            result = int(stub.return_value or 0)
        self.session.write_register(self.session.spec.ret, result)
        self.log.append(
            ApiCall(
                name=stub.name,
                address=address,
                args=args[: max(stub.argc, 4)],
                return_value=result,
                pc=address,
            )
        )
        return True

    def alloc(self, size: int, *, zero: bool = False, align: int = 16) -> int:
        size = max(int(size), 1)
        aligned = (size + align - 1) & ~(align - 1)
        for index, (addr, free_size) in enumerate(self.heap.free_list):
            if free_size >= aligned:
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

    def _malloc(self, args: list[int]) -> int:
        return self.alloc(args[0] if args else 0)

    def _calloc(self, args: list[int]) -> int:
        nmemb = args[0] if args else 0
        size = args[1] if len(args) > 1 else 0
        return self.alloc(nmemb * size, zero=True)

    def _heap_alloc(self, args: list[int]) -> int:
        flags = args[1] if len(args) > 1 else 0
        size = args[2] if len(args) > 2 else 0
        zero = bool(flags & 0x8)
        return self.alloc(size, zero=zero)

    def _virtual_alloc(self, args: list[int]) -> int:
        size = args[1] if len(args) > 1 else 0x1000
        size = max(size, 0x1000)
        return self.alloc(size, zero=True, align=0x1000)

    def _virtual_free(self, args: list[int]) -> int:
        return self.free(args[0] if args else 0)

    def _free(self, args: list[int]) -> int:
        self.free(args[0] if args else 0)
        return 0

    def _memcpy(self, args: list[int]) -> int:
        dst, src, n = args[0], args[1], args[2]
        data = self.session.read_memory_raw(src, n)
        self.session.write_memory_raw(dst, data)
        return dst

    def _memset(self, args: list[int]) -> int:
        dst, value, n = args[0], args[1] & 0xFF, args[2]
        self.session.write_memory_raw(dst, bytes([value]) * n)
        return dst

    def _strlen(self, args: list[int]) -> int:
        addr = args[0]
        length = 0
        while True:
            byte = self.session.read_memory_raw(addr + length, 1)[0]
            if byte == 0:
                return length
            length += 1
            if length > 0x100000:
                return length

    def _read_cstr(self, addr: int) -> str:
        if addr == 0:
            return ""
        data = bytearray()
        for i in range(512):
            byte = self.session.read_memory_raw(addr + i, 1)[0]
            if byte == 0:
                break
            data.append(byte)
        return data.decode("utf-8", errors="replace")

    def _read_wstr(self, addr: int) -> str:
        if addr == 0:
            return ""
        chars: list[str] = []
        for i in range(512):
            raw = self.session.read_memory_raw(addr + i * 2, 2)
            code = int.from_bytes(raw, "little")
            if code == 0:
                break
            chars.append(chr(code))
        return "".join(chars)

    def _load_library(self, args: list[int]) -> int:
        name = self._read_cstr(args[0] if args else 0).lower()
        return self._module_handle(name)

    def _load_library_w(self, args: list[int]) -> int:
        name = self._read_wstr(args[0] if args else 0).lower()
        return self._module_handle(name)

    def _module_handle(self, name: str) -> int:
        key = name or "module"
        if key not in self.modules:
            self.modules[key] = self.next_module
            self.next_module += 0x10000
        return self.modules[key]

    def _get_proc_address(self, args: list[int]) -> int:
        proc = args[1] if len(args) > 1 else 0
        if proc < 0x10000:
            name = f"ordinal_{proc}"
        else:
            name = self._read_cstr(proc)
        existing = self.by_name.get(name.lower())
        if existing:
            return existing.address
        stub = self.install(name or "unknown_proc", return_value=0)
        return stub.address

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
