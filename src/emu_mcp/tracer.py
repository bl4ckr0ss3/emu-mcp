"""Instruction tracing, summaries, and Tenet export."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from emu_mcp.util import hex_addr


@dataclass
class TraceEvent:
    pc: int
    registers: dict[str, int]
    reads: list[tuple[int, bytes]] = field(default_factory=list)
    writes: list[tuple[int, bytes]] = field(default_factory=list)


class Tracer:
    def __init__(self) -> None:
        self.active = False
        self.events: list[TraceEvent] = []
        self.insn_count = 0
        self.address_hits: Counter[int] = Counter()
        self.block_hits: Counter[int] = Counter()
        self.edges: Counter[tuple[int, int]] = Counter()
        self._pending_pc: int | None = None
        self._pending_regs: dict[str, int] | None = None
        self._pending_reads: list[tuple[int, int]] = []
        self._pending_writes: list[tuple[int, int, int]] = []
        self._last_pc: int | None = None
        self._started_regs: dict[str, int] | None = None
        self._read_mem = None

    def start(self, read_mem=None) -> None:
        self.active = True
        self._read_mem = read_mem
        self.events.clear()
        self.insn_count = 0
        self.address_hits.clear()
        self.block_hits.clear()
        self.edges.clear()
        self._pending_pc = None
        self._pending_regs = None
        self._pending_reads = []
        self._pending_writes = []
        self._last_pc = None
        self._started_regs = None

    def stop(self) -> None:
        self.active = False

    def on_block(self, address: int) -> None:
        if not self.active:
            return
        self.block_hits[address] += 1
        if self._last_pc is not None:
            self.edges[(self._last_pc, address)] += 1

    def begin_instruction(self, pc: int, registers: dict[str, int]) -> None:
        if not self.active:
            return
        if self._pending_pc is not None and self._pending_regs is not None:
            self._commit(registers, read_mem=self._read_mem)
        self._pending_pc = pc
        self._pending_regs = dict(registers)
        self._pending_reads = []
        self._pending_writes = []
        if self._started_regs is None:
            self._started_regs = dict(registers)
        self.insn_count += 1
        self.address_hits[pc] += 1
        self._last_pc = pc

    def record_read(self, address: int, size: int) -> None:
        if self.active and self._pending_pc is not None:
            self._pending_reads.append((address, size))

    def record_write(self, address: int, size: int, value: int) -> None:
        if self.active and self._pending_pc is not None:
            self._pending_writes.append((address, size, value))

    def finish(self, registers: dict[str, int], read_mem) -> None:
        if self._pending_pc is not None and self._pending_regs is not None:
            self._commit(registers, read_mem=read_mem)
            self._pending_pc = None
            self._pending_regs = None

    def _commit(self, current_regs: dict[str, int], read_mem=None) -> None:
        assert self._pending_pc is not None
        reads: list[tuple[int, bytes]] = []
        writes: list[tuple[int, bytes]] = []
        for addr, size in self._pending_reads:
            data = b""
            if read_mem is not None:
                try:
                    data = read_mem(addr, size)
                except Exception:
                    data = b"\x00" * size
            else:
                data = b"\x00" * size
            reads.append((addr, data))
        for addr, size, value in self._pending_writes:
            data = b""
            if read_mem is not None:
                try:
                    data = read_mem(addr, size)
                except Exception:
                    data = int(value).to_bytes(min(size, 8), "little")[:size]
            else:
                data = int(value & ((1 << (8 * min(size, 8))) - 1)).to_bytes(min(size, 8), "little")
                if size > len(data):
                    data = data + b"\x00" * (size - len(data))
            writes.append((addr, data[:size]))
        self.events.append(
            TraceEvent(
                pc=self._pending_pc,
                registers=dict(current_regs),
                reads=reads,
                writes=writes,
            )
        )

    def summary(self, *, top: int = 16) -> dict[str, Any]:
        hot_loops = []
        for (src, dst), count in self.edges.most_common():
            if dst <= src and count >= 3:
                hot_loops.append({"from": hex_addr(src), "to": hex_addr(dst), "count": count})
            if len(hot_loops) >= top:
                break
        dispatchers = [
            {"address": hex_addr(addr), "hits": hits}
            for addr, hits in self.block_hits.most_common(top)
        ]
        return {
            "active": self.active,
            "instructions": self.insn_count,
            "events": len(self.events),
            "unique_addresses": len(self.address_hits),
            "unique_blocks": len(self.block_hits),
            "address_hits": [
                {"address": hex_addr(addr), "hits": hits}
                for addr, hits in self.address_hits.most_common(top)
            ],
            "block_hits": dispatchers,
            "hot_loops": hot_loops,
        }

    def export_tenet(self, arch_regs: tuple[str, ...], pc_name: str) -> str:
        if not self.events and self._started_regs is None:
            return ""
        lines: list[str] = []
        start_regs = self._started_regs or (self.events[0].registers if self.events else {})
        first_parts = [f"{name}=0x{start_regs.get(name, 0):x}" for name in arch_regs if name != pc_name]
        first_pc = self.events[0].pc if self.events else start_regs.get(pc_name, 0)
        first_parts.append(f"{pc_name}=0x{first_pc:x}")
        lines.append(",".join(first_parts))
        prev = dict(start_regs)
        for event in self.events:
            parts: list[str] = []
            for name in arch_regs:
                if name == pc_name:
                    continue
                value = event.registers.get(name, prev.get(name, 0))
                if prev.get(name) != value:
                    parts.append(f"{name}=0x{value:x}")
            for addr, data in event.reads:
                parts.append(f"mr=0x{addr:x}:{data.hex()}")
            for addr, data in event.writes:
                parts.append(f"mw=0x{addr:x}:{data.hex()}")
            parts.append(f"{pc_name}=0x{event.pc:x}")
            lines.append(",".join(parts))
            prev = dict(event.registers)
            prev[pc_name] = event.pc
        return "\n".join(lines) + ("\n" if lines else "")
