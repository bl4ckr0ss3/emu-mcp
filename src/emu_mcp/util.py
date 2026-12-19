"""Parsing and formatting helpers."""

from __future__ import annotations

import re
from typing import Any

from emu_mcp.errors import EmuMcpError

PAGE_SIZE = 0x1000
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def align_down(value: int, align: int = PAGE_SIZE) -> int:
    return value & ~(align - 1)


def align_up(value: int, align: int = PAGE_SIZE) -> int:
    return (value + align - 1) & ~(align - 1)


def parse_int(value: Any, *, field: str = "value") -> int:
    if value is None:
        raise EmuMcpError(f"Missing integer field: {field}", code="invalid_argument")
    if isinstance(value, bool):
        raise EmuMcpError(f"Invalid integer for {field}: {value!r}", code="invalid_argument")
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        text = value.strip().lower().replace("_", "")
        if not text:
            raise EmuMcpError(f"Empty integer for {field}", code="invalid_argument")
        try:
            if text.startswith(("0x", "+0x", "-0x")):
                return int(text, 16)
            if text.startswith(("0b", "0o")):
                return int(text, 0)
            if _HEX_RE.fullmatch(text) and any(c in text for c in "abcdef"):
                return int(text, 16)
            return int(text, 10)
        except ValueError as exc:
            raise EmuMcpError(f"Invalid integer for {field}: {value!r}", code="invalid_argument") from exc
    raise EmuMcpError(f"Invalid integer for {field}: {value!r}", code="invalid_argument")


def parse_optional_int(value: Any, *, field: str = "value") -> int | None:
    if value is None or value == "":
        return None
    return parse_int(value, field=field)


def parse_bytes(value: Any, *, field: str = "data") -> bytes:
    if value is None:
        raise EmuMcpError(f"Missing bytes field: {field}", code="invalid_argument")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        text = value.strip().replace(" ", "").replace("\n", "").replace("0x", "")
        if len(text) % 2:
            raise EmuMcpError(f"Odd-length hex string for {field}", code="invalid_argument")
        try:
            return bytes.fromhex(text)
        except ValueError as exc:
            raise EmuMcpError(f"Invalid hex for {field}", code="invalid_argument") from exc
    if isinstance(value, list):
        try:
            return bytes(int(x) & 0xFF for x in value)
        except (TypeError, ValueError) as exc:
            raise EmuMcpError(f"Invalid byte list for {field}", code="invalid_argument") from exc
    raise EmuMcpError(f"Invalid bytes for {field}", code="invalid_argument")


def hex_bytes(data: bytes) -> str:
    return data.hex()


def hex_addr(value: int) -> str:
    return hex(value)


def ascii_preview(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def parse_addr_list(value: Any, *, field: str = "addresses") -> list[int]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [parse_int(item, field=field) for item in value]
    return [parse_int(value, field=field)]
