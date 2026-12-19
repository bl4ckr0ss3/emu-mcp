"""Snapshot capture, restore, and state diffing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from emu_mcp.analysis import (
    ascii_strings_preview,
    detect_magic_in_diff,
    shannon_entropy,
    utf16_strings_preview,
)
from emu_mcp.errors import SnapshotNotFound
from emu_mcp.util import hex_addr, hex_bytes


@dataclass
class Snapshot:
    snapshot_id: str
    registers: dict[str, int]
    memory: dict[int, bytes]
    heap_state: dict[str, Any]
    stub_state: dict[str, Any]
    breakpoints: list[int]
    pc: int
    extra: dict[str, Any] = field(default_factory=dict)


class SnapshotStore:
    def __init__(self) -> None:
        self._items: dict[str, Snapshot] = {}
        self._counter = 0

    def create(self, snapshot: Snapshot) -> Snapshot:
        self._items[snapshot.snapshot_id] = snapshot
        return snapshot

    def next_id(self) -> str:
        self._counter += 1
        return f"snap-{self._counter}"

    def get(self, snapshot_id: str) -> Snapshot:
        try:
            return self._items[snapshot_id]
        except KeyError as exc:
            raise SnapshotNotFound(snapshot_id) from exc

    def list(self) -> list[dict[str, Any]]:
        return [
            {
                "snapshot_id": snap.snapshot_id,
                "pc": hex_addr(snap.pc),
                "regions": len(snap.memory),
                "breakpoints": [hex_addr(addr) for addr in snap.breakpoints],
            }
            for snap in self._items.values()
        ]

    def delete_all(self) -> None:
        self._items.clear()


def diff_registers(before: dict[str, int], after: dict[str, int]) -> dict[str, dict[str, str]]:
    changed: dict[str, dict[str, str]] = {}
    names = sorted(set(before) | set(after))
    for name in names:
        old = before.get(name)
        new = after.get(name)
        if old != new:
            changed[name] = {
                "before": hex_addr(old or 0),
                "after": hex_addr(new or 0),
            }
    return changed


def diff_memory(
    before: dict[int, bytes],
    after: dict[int, bytes],
    *,
    max_ranges: int = 256,
) -> tuple[list[dict[str, Any]], bool]:
    ranges: list[dict[str, Any]] = []
    truncated = False
    bases = sorted(set(before) | set(after))
    for base in bases:
        old = before.get(base, b"")
        new = after.get(base, b"")
        length = max(len(old), len(new))
        if len(old) < length:
            old = old + b"\x00" * (length - len(old))
        if len(new) < length:
            new = new + b"\x00" * (length - len(new))
        i = 0
        page_spans: list[tuple[int, int]] = []
        while i < length:
            if old[i] == new[i]:
                i += 1
                continue
            start = i
            while i < length and old[i] != new[i]:
                i += 1
            page_spans.append((start, i))
        # Merge nearby spans so UTF-16LE strings (with interleaved NULs) stay intact.
        merged: list[tuple[int, int]] = []
        for start, end in page_spans:
            if merged and start - merged[-1][1] <= 16:
                merged[-1] = (merged[-1][0], end)
            else:
                merged.append((start, end))
        for start, end in merged:
            if len(ranges) >= max_ranges:
                truncated = True
                return ranges, truncated
            chunk_before = old[start:end]
            chunk_after = new[start:end]
            entropy_before = shannon_entropy(chunk_before)
            entropy_after = shannon_entropy(chunk_after)
            ranges.append(
                {
                    "address": hex_addr(base + start),
                    "size": end - start,
                    "before": hex_bytes(chunk_before),
                    "after": hex_bytes(chunk_after),
                    "page": hex_addr(base),
                    "ascii_preview": ascii_strings_preview(chunk_after),
                    "utf16_preview": utf16_strings_preview(chunk_after),
                    "entropy_before": entropy_before,
                    "entropy_after": entropy_after,
                    "entropy_delta": round(entropy_after - entropy_before, 6),
                    "magic_detected": detect_magic_in_diff(chunk_before, chunk_after),
                }
            )
    return ranges, truncated
