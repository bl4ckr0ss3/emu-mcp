"""Single Unicorn emulation session."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from unicorn import (
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_PROT_ALL,
    UcError,
)

from emu_mcp.arch import default_abi, get_spec, make_disassembler, make_emulator, reg_id
from emu_mcp.errors import EmuMcpError, MemoryFault
from emu_mcp.loader import LoadedImage, mapped_span
from emu_mcp.snapshots import Snapshot, SnapshotStore, diff_memory, diff_registers
from emu_mcp.strings import extract_strings_from_regions, find_bytes, find_pattern, parse_hex_pattern
from emu_mcp.stubber import STUB_BASE, ApiStubber, abi_arg_registers
from emu_mcp.tracer import Tracer
from emu_mcp.util import PAGE_SIZE, align_down, ascii_preview, hex_addr, hex_bytes, parse_int

STACK_BASE = 0x000000007F000000
STACK_SIZE = 0x00100000
TEB_BASE = 0x000000007FF00000
PEB_BASE = 0x000000007FF01000
STOP_ADDR = 0x00000000DEAD0000
DEFAULT_MAX_INSNS = 1_000_000
DEFAULT_TIMEOUT_MS = 5_000


@dataclass
class Region:
    start: int
    size: int
    name: str
    perm: str
    kind: str


@dataclass
class RunState:
    start_pc: int
    stop_addrs: set[int]
    max_instructions: int
    instructions: int = 0
    stop_reason: str = "completed"
    hit_breakpoint: int | None = None
    first_hook: bool = True
    started_at: float = field(default_factory=time.monotonic)
    timeout_ms: int = DEFAULT_TIMEOUT_MS


class EmulationSession:
    def __init__(
        self,
        session_id: str,
        image: LoadedImage,
        *,
        abi: str | None = None,
        stack_size: int = STACK_SIZE,
        init_win_env: bool = True,
    ) -> None:
        self.session_id = session_id
        self.image = image
        self.spec = get_spec(image.arch)
        self.abi = abi or default_abi(image.arch, image.os)
        self.uc = make_emulator(image.arch)
        self.cs = make_disassembler(image.arch)
        self.regions: list[Region] = []
        self._pages: set[int] = set()
        self.breakpoints: set[int] = set()
        self.snapshots = SnapshotStore()
        self.stubber = ApiStubber(self)
        self.tracer = Tracer()
        self.win_env: Any = None
        self.lock = threading.RLock()
        self.stack_size = stack_size
        self.created_at = time.time()
        self.last_stop: dict[str, Any] | None = None
        self._run: RunState | None = None
        self._hooks: list[int] = []
        self._install_hooks()
        self._map_image()
        self.stubber.ensure_runtime_maps()
        self._setup_runtime()
        if init_win_env and image.os == "windows" and self.spec.name in {"x86", "x64"}:
            self.setup_windows_env()
        self.stubber.install_imports()

    def close(self) -> None:
        with self.lock:
            for handle in self._hooks:
                try:
                    self.uc.hook_del(handle)
                except Exception:
                    pass
            self._hooks.clear()
            self.snapshots.delete_all()

    # --- mapping / memory -------------------------------------------------
    def _page_mapped(self, page: int) -> bool:
        return page in self._pages

    def is_mapped(self, address: int, size: int = 1) -> bool:
        if size <= 0:
            return True
        start = align_down(address)
        end = align_down(address + size - 1)
        page = start
        while page <= end:
            if page not in self._pages:
                return False
            page += PAGE_SIZE
        return True

    def map_region(
        self,
        address: int,
        size: int,
        *,
        name: str = "map",
        perm: str = "rwx",
        kind: str = "user",
    ) -> dict[str, Any]:
        if size <= 0:
            raise EmuMcpError("Map size must be positive", code="invalid_argument")
        start, map_size = mapped_span(address, size)
        page = start
        end = start + map_size
        while page < end:
            run_start = page
            while page < end and page not in self._pages:
                page += PAGE_SIZE
            if page > run_start:
                self.uc.mem_map(run_start, page - run_start, UC_PROT_ALL)
                for mapped in range(run_start, page, PAGE_SIZE):
                    self._pages.add(mapped)
            while page < end and page in self._pages:
                page += PAGE_SIZE
        region = Region(start=start, size=map_size, name=name, perm=perm, kind=kind)
        self.regions.append(region)
        return {
            "address": hex_addr(start),
            "size": map_size,
            "name": name,
            "perm": perm,
            "kind": kind,
        }

    def _map_image(self) -> None:
        for segment in self.image.segments:
            self.map_region(
                segment.address,
                segment.mem_size,
                name=segment.name,
                perm=segment.perm,
                kind=segment.kind,
            )
            if segment.data:
                self.write_memory_raw(segment.address, segment.data)

    def _setup_runtime(self) -> None:
        self.map_region(STACK_BASE, self.stack_size, name="stack", perm="rw", kind="stack")
        self.map_region(STOP_ADDR, PAGE_SIZE, name="stop", perm="rx", kind="stop")
        trap = self.spec.ret_insn + self.spec.nop_insn * 8
        self.write_memory_raw(STOP_ADDR, trap[:PAGE_SIZE] if len(trap) < PAGE_SIZE else trap)
        # Fill stop page with NOPs then a tight loop at the end as a safety net.
        self.write_memory_raw(STOP_ADDR, self.spec.nop_insn * (PAGE_SIZE // max(len(self.spec.nop_insn), 1)))
        if self.spec.name in {"x86", "x64"}:
            self.write_memory_raw(STOP_ADDR, b"\xeb\xfe")  # jmp $
        elif self.spec.name == "arm64":
            self.write_memory_raw(STOP_ADDR, b"\x00\x00\x00\x14")  # b .
        elif self.spec.name == "arm":
            self.write_memory_raw(STOP_ADDR, b"\xfe\xff\xff\xea")  # b .
        else:
            self.write_memory_raw(STOP_ADDR, b"\xff\xff\x00\x10\x00\x00\x00\x00")  # b .; nop

        sp = STACK_BASE + self.stack_size - 0x800
        self.write_register(self.spec.sp, sp)
        if self.spec.ptr_size == 8 and self.spec.name == "x64":
            sp -= 8
            self.write_register("rsp", sp)
            self.write_memory_raw(sp, STOP_ADDR.to_bytes(8, "little"))
        elif self.spec.name == "x86":
            sp -= 4
            self.write_register("esp", sp)
            self.write_memory_raw(sp, STOP_ADDR.to_bytes(4, "little"))
        elif self.spec.lr:
            self.write_register(self.spec.lr, STOP_ADDR)

        if self.spec.name in {"x86", "x64"}:
            self._setup_teb()

        self.write_register(self.spec.pc, self.image.entry)

    def _setup_teb(self) -> None:
        self.map_region(TEB_BASE, PAGE_SIZE, name="teb", perm="rw", kind="teb")
        self.map_region(PEB_BASE, PAGE_SIZE, name="peb", perm="rw", kind="peb")
        if self.spec.name == "x64":
            self.write_memory_raw(TEB_BASE + 0x30, TEB_BASE.to_bytes(8, "little"))
            self.write_memory_raw(TEB_BASE + 0x60, PEB_BASE.to_bytes(8, "little"))
            self.uc.reg_write(reg_id("x64", "gs_base"), TEB_BASE)
        else:
            from emu_mcp.winenv import _setup_x86_gdt

            self.write_memory_raw(TEB_BASE + 0x18, TEB_BASE.to_bytes(4, "little"))
            self.write_memory_raw(TEB_BASE + 0x30, PEB_BASE.to_bytes(4, "little"))
            _setup_x86_gdt(self, TEB_BASE)
        self.write_memory_raw(
            PEB_BASE + (0x10 if self.spec.name == "x64" else 0x08),
            self.image.image_base.to_bytes(self.spec.ptr_size, "little"),
        )

    def setup_windows_env(self, *, image_name: str = "sample.exe") -> dict[str, Any]:
        from emu_mcp.winenv import setup_windows_env as _setup_win_env

        with self.lock:
            return _setup_win_env(self, image_name=image_name)

    def read_memory_raw(self, address: int, size: int) -> bytes:
        if size < 0:
            raise MemoryFault("Negative read size")
        if size == 0:
            return b""
        try:
            return bytes(self.uc.mem_read(address, size))
        except UcError as exc:
            raise MemoryFault(f"Failed to read {size} bytes at {hex_addr(address)}: {exc}") from exc

    def write_memory_raw(self, address: int, data: bytes) -> None:
        if not data:
            return
        if not self.is_mapped(address, len(data)):
            self.map_region(address, len(data), name="auto", perm="rwx", kind="auto")
        try:
            self.uc.mem_write(address, data)
        except UcError as exc:
            raise MemoryFault(f"Failed to write {len(data)} bytes at {hex_addr(address)}: {exc}") from exc

    def write_pointer(self, address: int, value: int) -> None:
        self.write_memory_raw(address, int(value).to_bytes(self.spec.ptr_size, "little"))

    def read_pointer(self, address: int) -> int:
        return int.from_bytes(self.read_memory_raw(address, self.spec.ptr_size), "little")

    # --- registers --------------------------------------------------------
    def read_register(self, name: str) -> int:
        key = name.lower()
        if self.spec.name == "arm64" and key == "lr":
            key = "lr"
        return int(self.uc.reg_read(reg_id(self.spec.name, key)))

    def write_register(self, name: str, value: int) -> None:
        width = 64 if self.spec.bits == 64 or name.lower() in {"gs_base", "fs_base"} else 32
        self.uc.reg_write(reg_id(self.spec.name, name.lower()), int(value) & ((1 << width) - 1))

    def read_registers(self, names: list[str] | None = None) -> dict[str, int]:
        selected = names or list(self.spec.gprs)
        return {name.lower(): self.read_register(name) for name in selected}

    def write_registers(self, values: dict[str, Any]) -> dict[str, int]:
        for name, value in values.items():
            self.write_register(name, parse_int(value, field=name))
        return self.read_registers(list(values))

    def gpr_snapshot(self) -> dict[str, int]:
        regs = {}
        for name in self.spec.tenet_regs:
            lookup = name
            if self.spec.name == "arm64" and name in {"fp", "lr"}:
                lookup = name
            try:
                regs[name] = self.read_register(lookup)
            except EmuMcpError:
                continue
        # Keep canonical PC/SP names too.
        regs[self.spec.pc] = self.read_register(self.spec.pc)
        regs[self.spec.sp] = self.read_register(self.spec.sp)
        return regs

    def read_call_args(self, count: int) -> list[int]:
        args: list[int] = []
        reg_names = abi_arg_registers(self)
        for name in reg_names:
            if len(args) >= count:
                break
            args.append(self.read_register(name))
        sp = self.read_register(self.spec.sp)
        ptr = self.spec.ptr_size
        if self.spec.name in {"x86", "x64"}:
            if self.abi == "win64":
                stack_off = ptr + 0x20
            elif self.spec.name == "x64":
                stack_off = ptr
            else:
                stack_off = ptr
            index = 0
            while len(args) < count:
                args.append(self.read_pointer(sp + stack_off + index * ptr))
                index += 1
        elif self.spec.name in {"arm", "mips"}:
            index = 0
            while len(args) < count:
                args.append(self.read_pointer(sp + index * ptr))
                index += 1
        else:
            index = 0
            while len(args) < count:
                args.append(self.read_register(f"x{len(reg_names) + index}") if len(reg_names) + index <= 7 else self.read_pointer(sp + index * ptr))
                index += 1
        return args[:count]

    # --- hooks ------------------------------------------------------------
    def _install_hooks(self) -> None:
        self._hooks.append(self.uc.hook_add(UC_HOOK_CODE, self._on_code))
        self._hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, self._on_block))
        self._hooks.append(self.uc.hook_add(UC_HOOK_MEM_READ, self._on_mem_read))
        self._hooks.append(self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_mem_write))

    def _on_block(self, uc, address, size, user_data) -> None:  # noqa: ANN001
        self.tracer.on_block(address)

    def _on_mem_read(self, uc, access, address, size, value, user_data) -> None:  # noqa: ANN001
        self.tracer.record_read(address, size)

    def _on_mem_write(self, uc, access, address, size, value, user_data) -> None:  # noqa: ANN001
        self.tracer.record_write(address, size, value)

    def _on_code(self, uc, address, size, user_data) -> None:  # noqa: ANN001
        run = self._run
        if run is None:
            return
        if address == STOP_ADDR or address in run.stop_addrs:
            run.stop_reason = "until"
            uc.emu_stop()
            return
        if address in self.breakpoints and not (run.first_hook and address == run.start_pc):
            run.stop_reason = "breakpoint"
            run.hit_breakpoint = address
            uc.emu_stop()
            return
        run.first_hook = False
        if self.stubber.handle_if_stub(address):
            # Let the stub's RET/BX LR execute after the handler fills the return register.
            pass
        if run.instructions >= run.max_instructions:
            run.stop_reason = "max_instructions"
            uc.emu_stop()
            return
        self.tracer.begin_instruction(address, self.gpr_snapshot())
        run.instructions += 1
        if run.timeout_ms and (time.monotonic() - run.started_at) * 1000 >= run.timeout_ms:
            run.stop_reason = "timeout"
            uc.emu_stop()

    # --- execution --------------------------------------------------------
    def emulate_until(
        self,
        *,
        start: int | None = None,
        end: int | list[int] | None = None,
        max_instructions: int = DEFAULT_MAX_INSNS,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ) -> dict[str, Any]:
        with self.lock:
            start_pc = self.image.entry if start is None else start
            if start is not None:
                self.write_register(self.spec.pc, start_pc)
            else:
                start_pc = self.read_register(self.spec.pc)
            stops: set[int] = {STOP_ADDR}
            if end is None:
                pass
            elif isinstance(end, list):
                stops.update(end)
            else:
                stops.add(int(end))
            before = self.gpr_snapshot()
            self._run = RunState(
                start_pc=start_pc,
                stop_addrs=stops,
                max_instructions=max(1, int(max_instructions)),
                timeout_ms=max(0, int(timeout_ms)),
            )
            timeout_us = int(timeout_ms) * 1000 if timeout_ms else 0
            fault = None
            try:
                self.uc.emu_start(start_pc, 0, timeout=timeout_us, count=self._run.max_instructions)
            except UcError as exc:
                fault = str(exc)
                if self._run.stop_reason == "completed":
                    self._run.stop_reason = "fault"
            if self._run.stop_reason == "completed":
                if self._run.instructions >= self._run.max_instructions:
                    pc_now = self.read_register(self.spec.pc)
                    if pc_now not in stops:
                        self._run.stop_reason = "max_instructions"
                elif timeout_ms:
                    elapsed = (time.monotonic() - self._run.started_at) * 1000
                    if elapsed >= timeout_ms and self.read_register(self.spec.pc) not in stops:
                        self._run.stop_reason = "timeout"
            after = self.gpr_snapshot()
            self.tracer.finish(after, self._safe_read)
            pc = self.read_register(self.spec.pc)
            if pc in stops and self._run.stop_reason == "completed":
                self._run.stop_reason = "until"
            result = {
                "session_id": self.session_id,
                "stop_reason": self._run.stop_reason,
                "pc": hex_addr(pc),
                "instructions": self._run.instructions,
                "breakpoint": hex_addr(self._run.hit_breakpoint) if self._run.hit_breakpoint is not None else None,
                "fault": fault,
                "registers_changed": {
                    name: {"before": hex_addr(before.get(name, 0)), "after": hex_addr(after.get(name, 0))}
                    for name in after
                    if before.get(name) != after.get(name)
                },
                "disassembly": self.disassemble(pc, 8),
            }
            self.last_stop = result
            self._run = None
            return result

    def step(self, count: int = 1) -> dict[str, Any]:
        with self.lock:
            steps = []
            count = max(1, int(count))
            for _ in range(count):
                pc = self.read_register(self.spec.pc)
                before = self.gpr_snapshot()
                decoded = self.disassemble(pc, 1)
                result = self.emulate_until(start=pc, max_instructions=1, timeout_ms=DEFAULT_TIMEOUT_MS)
                after = self.gpr_snapshot()
                insn = decoded[0] if decoded else {"address": hex_addr(pc), "mnemonic": "?", "op_str": "", "bytes": ""}
                steps.append(
                    {
                        **insn,
                        "registers_changed": {
                            name: {"before": hex_addr(before.get(name, 0)), "after": hex_addr(after.get(name, 0))}
                            for name in after
                            if before.get(name) != after.get(name)
                        },
                        "stop_reason": result["stop_reason"],
                    }
                )
                if result["stop_reason"] in {"fault", "breakpoint"}:
                    break
            return {
                "session_id": self.session_id,
                "pc": hex_addr(self.read_register(self.spec.pc)),
                "steps": steps,
            }

    def disassemble(self, address: int, count: int = 8) -> list[dict[str, Any]]:
        try:
            blob = self.read_memory_raw(address, max(16 * count, 16))
        except MemoryFault:
            return []
        out = []
        for insn in self.cs.disasm(blob, address):
            out.append(
                {
                    "address": hex_addr(insn.address),
                    "bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "text": f"{insn.mnemonic} {insn.op_str}".strip(),
                }
            )
            if len(out) >= count:
                break
        return out

    def _safe_read(self, address: int, size: int) -> bytes:
        try:
            return self.read_memory_raw(address, size)
        except MemoryFault:
            return b"\x00" * size

    # --- breakpoints ------------------------------------------------------
    def set_breakpoint(self, address: int) -> dict[str, Any]:
        self.breakpoints.add(address)
        return {"address": hex_addr(address), "breakpoints": self.list_breakpoints()["breakpoints"]}

    def remove_breakpoint(self, address: int) -> dict[str, Any]:
        self.breakpoints.discard(address)
        return {"address": hex_addr(address), "removed": True, "breakpoints": self.list_breakpoints()["breakpoints"]}

    def list_breakpoints(self) -> dict[str, Any]:
        return {"breakpoints": [hex_addr(addr) for addr in sorted(self.breakpoints)]}

    # --- search / strings -------------------------------------------------
    def iter_mapped_bytes(self) -> list[tuple[int, bytes]]:
        spans: list[tuple[int, int]] = []
        pages = sorted(self._pages)
        if not pages:
            return []
        start = prev = pages[0]
        for page in pages[1:]:
            if page == prev + PAGE_SIZE:
                prev = page
                continue
            spans.append((start, prev + PAGE_SIZE - start))
            start = prev = page
        spans.append((start, prev + PAGE_SIZE - start))
        regions = []
        for base, size in spans:
            try:
                regions.append((base, self.read_memory_raw(base, size)))
            except MemoryFault:
                continue
        return regions

    def search_memory(
        self,
        *,
        pattern_hex: str | None = None,
        ascii_text: str | None = None,
        utf16_text: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        hits: list[dict[str, Any]] = []
        regions = self.iter_mapped_bytes()
        if pattern_hex:
            pattern = parse_hex_pattern(pattern_hex)
            for base, data in regions:
                for addr in find_pattern(data, pattern, base):
                    hits.append({"address": hex_addr(addr), "kind": "hex"})
                    if len(hits) >= limit:
                        return {"hits": hits, "count": len(hits)}
        if ascii_text:
            needle = ascii_text.encode("utf-8")
            for base, data in regions:
                for addr in find_bytes(data, needle, base):
                    hits.append({"address": hex_addr(addr), "kind": "ascii", "value": ascii_text})
                    if len(hits) >= limit:
                        return {"hits": hits, "count": len(hits)}
        if utf16_text:
            needle = utf16_text.encode("utf-16le")
            for base, data in regions:
                for addr in find_bytes(data, needle, base):
                    hits.append({"address": hex_addr(addr), "kind": "utf-16le", "value": utf16_text})
                    if len(hits) >= limit:
                        return {"hits": hits, "count": len(hits)}
        return {"hits": hits, "count": len(hits)}

    def extract_strings(self, *, min_length: int = 4, encodings: list[str] | None = None, limit: int = 500) -> dict[str, Any]:
        found = extract_strings_from_regions(
            self.iter_mapped_bytes(),
            min_length=min_length,
            encodings=encodings or ("ascii", "utf-16le"),
            limit=limit,
        )
        for item in found:
            item["address"] = hex_addr(item["address"])
        return {"strings": found, "count": len(found)}

    # --- snapshots --------------------------------------------------------
    def _memory_image(self) -> dict[int, bytes]:
        image: dict[int, bytes] = {}
        for page in sorted(self._pages):
            image[page] = self.read_memory_raw(page, PAGE_SIZE)
        return image

    def snapshot_create(self) -> dict[str, Any]:
        with self.lock:
            snap_id = self.snapshots.next_id()
            snap = Snapshot(
                snapshot_id=snap_id,
                registers=self.read_registers(
                    list(self.spec.gprs) + (["gs_base"] if self.spec.name == "x64" else [])
                ),
                memory=self._memory_image(),
                heap_state=self.stubber.snapshot(),
                stub_state={},
                breakpoints=sorted(self.breakpoints),
                pc=self.read_register(self.spec.pc),
            )
            self.snapshots.create(snap)
            return {"snapshot_id": snap_id, "pc": hex_addr(snap.pc), "regions": len(snap.memory)}

    def snapshot_restore(self, snapshot_id: str) -> dict[str, Any]:
        with self.lock:
            snap = self.snapshots.get(snapshot_id)
            current_pages = set(self._pages)
            snap_pages = set(snap.memory)
            for page in sorted(snap_pages - current_pages):
                self.map_region(page, PAGE_SIZE, name="restored", kind="restored")
            for page, data in snap.memory.items():
                self.uc.mem_write(page, data)
            for name, value in snap.registers.items():
                try:
                    self.write_register(name, value)
                except EmuMcpError:
                    continue
            self.stubber.restore(snap.heap_state)
            self.breakpoints = set(snap.breakpoints)
            return {
                "snapshot_id": snapshot_id,
                "pc": hex_addr(self.read_register(self.spec.pc)),
                "registers": {k: hex_addr(v) for k, v in self.read_registers().items()},
            }

    def snapshot_list(self) -> dict[str, Any]:
        return {"snapshots": self.snapshots.list()}

    def diff_state(self, snapshot_id: str) -> dict[str, Any]:
        with self.lock:
            snap = self.snapshots.get(snapshot_id)
            current_regs = self.read_registers(list(snap.registers))
            registers = diff_registers(snap.registers, current_regs)
            memory, truncated = diff_memory(snap.memory, self._memory_image())
            pages_changed = sorted({item["page"] for item in memory})
            return {
                "snapshot_id": snapshot_id,
                "registers": registers,
                "memory": memory,
                "pages_changed": pages_changed,
                "truncated": truncated,
            }

    # --- tracing ----------------------------------------------------------
    def trace_start(self) -> dict[str, Any]:
        self.tracer.start(read_mem=self._safe_read)
        return {"tracing": True}

    def trace_stop(self) -> dict[str, Any]:
        after = self.gpr_snapshot()
        self.tracer.finish(after, self._safe_read)
        self.tracer.stop()
        return {"tracing": False, "instructions": self.tracer.insn_count}

    def trace_summary(self) -> dict[str, Any]:
        return self.tracer.summary()

    def export_tenet(self) -> dict[str, Any]:
        if self.tracer.active:
            self.tracer.finish(self.gpr_snapshot(), self._safe_read)
        text = self.tracer.export_tenet(self.spec.tenet_regs, self.spec.pc)
        return {
            "format": "tenet",
            "lines": text.count("\n"),
            "trace": text,
        }

    # --- info -------------------------------------------------------------
    def info(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "format": self.image.format,
            "arch": self.image.arch,
            "os": self.image.os,
            "abi": self.abi,
            "entry": hex_addr(self.image.entry),
            "image_base": hex_addr(self.image.image_base),
            "pc": hex_addr(self.read_register(self.spec.pc)),
            "path": self.image.path,
            "imports": len(self.image.imports),
            "symbols": len(self.image.symbols),
            "breakpoints": [hex_addr(a) for a in sorted(self.breakpoints)],
            "win_env": self.win_env is not None,
        }

    def list_symbols(self, query: str | None = None) -> dict[str, Any]:
        items = []
        needle = (query or "").lower()
        for sym in self.image.symbols:
            if needle and needle not in sym.name.lower():
                continue
            items.append(
                {
                    "name": sym.name,
                    "address": hex_addr(sym.address),
                    "size": sym.size,
                    "kind": sym.kind,
                    "binding": sym.binding,
                }
            )
        return {"symbols": items, "count": len(items)}

    def list_imports(self) -> dict[str, Any]:
        items = []
        for imported in self.image.imports:
            stub = self.stubber.by_name.get(imported.name.lower())
            items.append(
                {
                    "name": imported.name,
                    "library": imported.library,
                    "iat": hex_addr(imported.iat_address) if imported.iat_address is not None else None,
                    "stub": hex_addr(stub.address) if stub else None,
                }
            )
        return {"imports": items, "count": len(items)}

    def list_memory_regions(self) -> dict[str, Any]:
        unicorn_regions = [
            {"start": hex_addr(begin), "end": hex_addr(end), "perm": perm}
            for begin, end, perm in self.uc.mem_regions()
        ]
        labeled = [
            {
                "address": hex_addr(region.start),
                "size": region.size,
                "name": region.name,
                "perm": region.perm,
                "kind": region.kind,
            }
            for region in self.regions
        ]
        return {"regions": labeled, "unicorn": unicorn_regions}

    def read_memory(self, address: int, size: int) -> dict[str, Any]:
        data = self.read_memory_raw(address, size)
        return {
            "address": hex_addr(address),
            "size": size,
            "hex": hex_bytes(data),
            "ascii": ascii_preview(data),
        }

    def write_memory(self, address: int, data: bytes) -> dict[str, Any]:
        self.write_memory_raw(address, data)
        return {"address": hex_addr(address), "size": len(data)}
