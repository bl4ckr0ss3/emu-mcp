"""Unpacker dump, payload scanning, and crypto-constant / loop detection."""

from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

from emu_mcp.errors import EmuMcpError, MemoryFault
from emu_mcp.strings import extract_ascii_strings, extract_utf16_strings
from emu_mcp.util import PAGE_SIZE, ascii_preview, hex_addr

if TYPE_CHECKING:
    from emu_mcp.session import EmulationSession

AES_SBOX_PREFIX = bytes(
    [
        0x63,
        0x7C,
        0x77,
        0x7B,
        0xF2,
        0x6B,
        0x6F,
        0xC5,
        0x30,
        0x01,
        0x67,
        0x2B,
        0xFE,
        0xD7,
        0xAB,
        0x76,
    ]
)
AES_RCON = bytes([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36])
CHACHA_CONST = b"expand 32-byte k"
SALSA_CONST = b"expand 16-byte k"
SHA256_IV = struct.pack(
    ">8I",
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
SHA256_IV_LE = struct.pack(
    "<8I",
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
SHA256_K_PREFIX = struct.pack(">4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
SHA256_K_PREFIX_LE = struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
MD5_IV = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
CRC32_POLY_LE = struct.pack("<I", 0xEDB88320)
CRC32_POLY_BE = struct.pack(">I", 0xEDB88320)
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "Mach-O",
    b"\xfe\xed\xfa\xcf": "Mach-O",
    b"\xce\xfa\xed\xfe": "Mach-O",
    b"\xcf\xfa\xed\xfe": "Mach-O",
    b"\xca\xfe\xba\xbe": "Mach-O",
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 6)


def ascii_strings_preview(data: bytes, *, min_length: int = 4, limit: int = 8) -> str:
    found = extract_ascii_strings(data, 0, min_length)
    if found:
        return " | ".join(item["value"] for item in found[:limit])
    return ascii_preview(data[:64])


def utf16_strings_preview(data: bytes, *, min_length: int = 4, limit: int = 8) -> str:
    found = extract_utf16_strings(data, 0, min_length)
    if not found:
        return ""
    return " | ".join(item["value"] for item in found[:limit])


def detect_magic(data: bytes) -> str | None:
    if not data:
        return None
    if data.startswith(b"MZ"):
        return "PE/MZ"
    if data.startswith(b"\x7fELF"):
        return "ELF"
    for magic, name in MACHO_MAGICS.items():
        if data.startswith(magic):
            return name
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08"):
        return "ZIP/PK"
    if data.startswith(b"\x1f\x8b"):
        return "GZIP"
    lowered = data[:64].lower()
    if b"https://" in lowered or b"http://" in lowered or lowered.startswith(b"http"):
        return "URL/HTTP"
    if b"http://" in data.lower() or b"https://" in data.lower():
        return "URL/HTTP"
    return None


def detect_magic_in_diff(before: bytes, after: bytes) -> str | None:
    magic = detect_magic(after)
    if magic is None:
        # Signature may sit inside a coalesced dirty chunk rather than at offset 0.
        for offset in range(0, max(0, len(after) - 1)):
            magic = detect_magic(after[offset:])
            if magic:
                break
    if magic is None:
        return None
    before_magic = detect_magic(before)
    if before_magic is None:
        for offset in range(0, max(0, len(before) - 1)):
            before_magic = detect_magic(before[offset:])
            if before_magic:
                break
    if before_magic == magic:
        return None
    return magic


def _pe_payload_size(session: EmulationSession, address: int, available: int) -> int | None:
    if available < 0x40:
        return None
    try:
        header = session.read_memory_raw(address, min(available, 0x200))
    except MemoryFault:
        return None
    if header[:2] != b"MZ" or len(header) < 0x40:
        return None
    e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 6 > available:
        return None
    try:
        pe_sig = session.read_memory_raw(address + e_lfanew, 6)
    except MemoryFault:
        return None
    if pe_sig[:4] != b"PE\x00\x00":
        return None
    size = min(available, PAGE_SIZE)
    try:
        opt = session.read_memory_raw(address + e_lfanew + 24, 0x40)
        magic = struct.unpack_from("<H", opt, 0)[0]
        if magic in {0x10B, 0x20B} and len(opt) >= 0x3C:
            size_of_image = struct.unpack_from("<I", opt, 0x38)[0]
            if 0x200 <= size_of_image <= available:
                size = size_of_image
            elif size_of_image > available:
                size = available
    except MemoryFault:
        pass
    return max(size, e_lfanew + 6)


def _elf_payload_size(session: EmulationSession, address: int, available: int) -> int | None:
    if available < 16:
        return None
    try:
        ident = session.read_memory_raw(address, 16)
    except MemoryFault:
        return None
    if ident[:4] != b"\x7fELF":
        return None
    ei_class = ident[4]
    try:
        if ei_class == 2 and available >= 64:
            hdr = session.read_memory_raw(address, 64)
            e_shoff = struct.unpack_from("<Q", hdr, 40)[0]
            e_shentsize = struct.unpack_from("<H", hdr, 58)[0]
            e_shnum = struct.unpack_from("<H", hdr, 60)[0]
            size = e_shoff + e_shentsize * e_shnum if e_shoff and e_shnum else min(available, PAGE_SIZE)
        elif ei_class == 1 and available >= 52:
            hdr = session.read_memory_raw(address, 52)
            e_shoff = struct.unpack_from("<I", hdr, 32)[0]
            e_shentsize = struct.unpack_from("<H", hdr, 46)[0]
            e_shnum = struct.unpack_from("<H", hdr, 48)[0]
            size = e_shoff + e_shentsize * e_shnum if e_shoff and e_shnum else min(available, PAGE_SIZE)
        else:
            size = min(available, PAGE_SIZE)
    except MemoryFault:
        size = min(available, PAGE_SIZE)
    return min(max(size, 16), available)


def _macho_payload_size(available: int) -> int:
    return min(available, PAGE_SIZE)


def _candidate_regions(session: EmulationSession) -> list[tuple[int, int, str]]:
    regions: list[tuple[int, int, str]] = []
    seen: set[int] = set()
    skip_kinds = {"stop", "teb", "peb", "stack", "stub", "winenv", "fake_dll", "gdt"}
    for region in session.regions:
        if region.kind in skip_kinds:
            continue
        writable = "w" in (region.perm or "")
        allocated = region.kind in {"heap", "user", "auto", "map", "ida", "restored", "code"}
        if writable or allocated:
            regions.append((region.start, region.size, region.kind))
            seen.add(region.start)
    for addr in session.stubber.heap.allocations:
        if addr not in seen:
            size = session.stubber.heap.allocations[addr]
            regions.append((addr, size, "heap"))
    return regions


def scan_unpacked_payloads(session: EmulationSession, *, min_size: int = 64) -> dict[str, Any]:
    min_size = max(int(min_size), 1)
    hits: list[dict[str, Any]] = []
    seen: set[int] = set()
    for start, size, kind in _candidate_regions(session):
        if size < min_size:
            continue
        try:
            blob = session.read_memory_raw(start, size)
        except MemoryFault:
            continue
        candidates: list[tuple[int, str]] = []
        search_from = 0
        while True:
            idx = blob.find(b"MZ", search_from)
            if idx < 0:
                break
            candidates.append((idx, "PE"))
            search_from = idx + 1
        search_from = 0
        while True:
            idx = blob.find(b"\x7fELF", search_from)
            if idx < 0:
                break
            candidates.append((idx, "ELF"))
            search_from = idx + 1
        for sig in MACHO_MAGICS:
            search_from = 0
            while True:
                idx = blob.find(sig, search_from)
                if idx < 0:
                    break
                candidates.append((idx, "Mach-O"))
                search_from = idx + 1
        candidates.sort(key=lambda item: item[0])
        for offset, guessed in candidates:
            window = blob[offset:]
            if len(window) < min_size:
                continue
            address = start + offset
            if address in seen:
                continue
            fmt = None
            payload_size = None
            if guessed == "PE":
                payload_size = _pe_payload_size(session, address, len(window))
                if payload_size is not None:
                    fmt = "PE"
            elif guessed == "ELF":
                payload_size = _elf_payload_size(session, address, len(window))
                if payload_size is not None:
                    fmt = "ELF"
            else:
                payload_size = _macho_payload_size(len(window))
                fmt = "Mach-O"
            if fmt and payload_size and payload_size >= min_size:
                try:
                    payload = session.read_memory_raw(address, payload_size)
                except MemoryFault:
                    payload = window[:payload_size]
                hits.append(
                    {
                        "address": hex_addr(address),
                        "size": len(payload),
                        "format": fmt,
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "preview": ascii_preview(payload[:32]),
                        "region_kind": kind,
                    }
                )
                seen.add(address)
    return {"payloads": hits, "count": len(hits)}


def dump_memory_to_file(
    session: EmulationSession,
    address: int,
    size: int,
    output_path: str,
) -> dict[str, Any]:
    if size <= 0:
        raise EmuMcpError("Dump size must be positive", code="invalid_argument")
    if not output_path:
        raise EmuMcpError("output_path is required", code="invalid_argument")
    data = session.read_memory_raw(address, size)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {
        "path": str(path),
        "address": hex_addr(address),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "magic": detect_magic(data),
        "preview": ascii_preview(data[:32]),
    }


def _scan_blob_for_constants(base: int, data: bytes) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    catalog = (
        ("AES S-box", AES_SBOX_PREFIX),
        ("AES Rcon", AES_RCON),
        ("ChaCha20", CHACHA_CONST),
        ("Salsa20", SALSA_CONST),
        ("SHA-256 IV", SHA256_IV),
        ("SHA-256 IV", SHA256_IV_LE),
        ("SHA-256 K", SHA256_K_PREFIX),
        ("SHA-256 K", SHA256_K_PREFIX_LE),
        ("MD5 IV", MD5_IV),
        ("CRC32 polynomial", CRC32_POLY_LE),
        ("CRC32 polynomial", CRC32_POLY_BE),
    )
    for name, needle in catalog:
        start = 0
        while True:
            idx = data.find(needle, start)
            if idx < 0:
                break
            findings.append(
                {
                    "kind": name,
                    "address": hex_addr(base + idx),
                    "size": len(needle),
                    "source": "memory",
                }
            )
            start = idx + 1
    # RC4 KSA often materializes the identity permutation 0..255.
    identity = bytes(range(256))
    idx = data.find(identity)
    if idx >= 0:
        findings.append(
            {
                "kind": "RC4 KSA identity",
                "address": hex_addr(base + idx),
                "size": 256,
                "source": "memory",
            }
        )
    return findings


def _trace_crypto_loops(session: EmulationSession) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    summary = session.tracer.summary()
    hot = summary.get("hot_loops") or []
    for loop in hot:
        start = int(str(loop["to"]), 16)
        end = int(str(loop["from"]), 16)
        span = abs(end - start) + 16
        try:
            insns = session.disassemble(min(start, end), max(8, min(span // 2, 32)))
        except Exception:
            insns = []
        text = " ".join(item.get("text", "") for item in insns).lower()
        kind = None
        if "xor" in text:
            kind = "XOR decryption loop"
        elif "rol" in text:
            kind = "ROL loop"
        elif "ror" in text:
            kind = "ROR loop"
        if kind:
            findings.append(
                {
                    "kind": kind,
                    "address": hex_addr(min(start, end)),
                    "loop_from": loop["from"],
                    "loop_to": loop["to"],
                    "count": loop["count"],
                    "source": "trace",
                    "disassembly": [item.get("text") for item in insns[:8]],
                }
            )
    # Also inspect recorded events for tight XOR loops even if summary edges missed them.
    xor_pcs: Counter[int] = Counter()
    for event in session.tracer.events:
        try:
            decoded = session.disassemble(event.pc, 1)
        except Exception:
            continue
        if decoded and decoded[0].get("mnemonic", "").lower() == "xor":
            xor_pcs[event.pc] += 1
    for pc, hits in xor_pcs.items():
        if hits >= 3:
            findings.append(
                {
                    "kind": "XOR decryption loop",
                    "address": hex_addr(pc),
                    "count": hits,
                    "source": "trace",
                }
            )
    # Deduplicate by (kind, address)
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in findings:
        key = (str(item["kind"]), str(item["address"]))
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def find_crypto_patterns(session: EmulationSession) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for base, data in session.iter_mapped_bytes():
        findings.extend(_scan_blob_for_constants(base, data))
    findings.extend(_trace_crypto_loops(session))
    return {"patterns": findings, "count": len(findings)}
