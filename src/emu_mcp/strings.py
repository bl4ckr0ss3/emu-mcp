"""Memory search and string extraction."""

from __future__ import annotations

from typing import Iterable

PRINTABLE = set(range(32, 127)) | {9}


def parse_hex_pattern(pattern: str) -> list[int | None]:
    text = pattern.strip().replace(" ", "").replace("\\x", "").replace("0x", "")
    if len(text) % 2:
        raise ValueError("Hex pattern must contain an even number of digits")
    out: list[int | None] = []
    for i in range(0, len(text), 2):
        chunk = text[i : i + 2]
        if chunk in {"??", "**"}:
            out.append(None)
        else:
            out.append(int(chunk, 16))
    if not out:
        raise ValueError("Empty hex pattern")
    return out


def find_pattern(haystack: bytes, pattern: list[int | None], base: int = 0) -> list[int]:
    hits: list[int] = []
    plen = len(pattern)
    limit = len(haystack) - plen + 1
    for i in range(max(limit, 0)):
        matched = True
        for j, expected in enumerate(pattern):
            if expected is not None and haystack[i + j] != expected:
                matched = False
                break
        if matched:
            hits.append(base + i)
    return hits


def find_bytes(haystack: bytes, needle: bytes, base: int = 0) -> list[int]:
    hits: list[int] = []
    start = 0
    while True:
        idx = haystack.find(needle, start)
        if idx < 0:
            break
        hits.append(base + idx)
        start = idx + 1
    return hits


def extract_ascii_strings(data: bytes, base: int, min_length: int) -> list[dict]:
    results: list[dict] = []
    start: int | None = None
    for i, byte in enumerate(data + b"\x00"):
        if byte in PRINTABLE and byte != 0:
            if start is None:
                start = i
            continue
        if start is not None and i - start >= min_length:
            raw = data[start:i]
            results.append(
                {
                    "address": base + start,
                    "encoding": "ascii",
                    "length": len(raw),
                    "value": raw.decode("ascii", errors="replace"),
                }
            )
        start = None
    return results


def extract_utf16_strings(data: bytes, base: int, min_length: int) -> list[dict]:
    results: list[dict] = []
    i = 0
    n = len(data)
    while i + 1 < n:
        chars: list[str] = []
        start = i
        while i + 1 < n:
            lo, hi = data[i], data[i + 1]
            if hi == 0 and lo in PRINTABLE and lo != 0:
                chars.append(chr(lo))
                i += 2
                continue
            break
        if len(chars) >= min_length:
            results.append(
                {
                    "address": base + start,
                    "encoding": "utf-16le",
                    "length": len(chars),
                    "value": "".join(chars),
                }
            )
            continue
        i = start + 1
    return results


def extract_strings_from_regions(
    regions: Iterable[tuple[int, bytes]],
    *,
    min_length: int = 4,
    encodings: Iterable[str] = ("ascii", "utf-16le"),
    limit: int = 500,
) -> list[dict]:
    wanted = {e.lower() for e in encodings}
    found: list[dict] = []
    for base, data in regions:
        if "ascii" in wanted:
            found.extend(extract_ascii_strings(data, base, min_length))
        if "utf-16le" in wanted or "utf16" in wanted or "utf-16" in wanted:
            found.extend(extract_utf16_strings(data, base, min_length))
        if len(found) >= limit:
            return found[:limit]
    found.sort(key=lambda item: (item["address"], item["encoding"]))
    return found[:limit]
