"""diff_state previews, unpacker dumps, and crypto-pattern detection."""

from __future__ import annotations

import hashlib
from pathlib import Path

from tests.helpers import build_pe32plus_x64, xor_bytes

BASE = 0x10000000
BUF = 0x10004000
ALLOC_SLOT = 0x10005000


def test_diff_state_ascii_utf16_entropy_and_magic(engine) -> None:
    info = engine.create_session(shellcode_hex="90c3", arch="x64", base=hex(BASE), kind="shellcode")
    sid = info["session_id"]
    engine.map_memory(BUF, 0x1000, session_id=sid, name="scratch")
    engine.write_memory(BUF, (b"\x00" * 64).hex(), session_id=sid)
    snap = engine.snapshot_create(sid)
    payload = b"HELLO_DIFF_STATE" + "WIDE_PREVIEW".encode("utf-16le") + b"MZ" + b"\x00" * 16
    engine.write_memory(BUF, payload.hex(), session_id=sid)
    diff = engine.diff_state(snap["snapshot_id"], session_id=sid)
    assert diff["memory"]
    chunk = next(item for item in diff["memory"] if item["address"] == hex(BUF) or int(item["address"], 16) == BUF)
    assert "ascii_preview" in chunk
    assert "utf16_preview" in chunk
    assert "entropy_before" in chunk
    assert "entropy_after" in chunk
    assert "entropy_delta" in chunk
    assert "HELLO_DIFF_STATE" in chunk["ascii_preview"]
    assert "WIDE_PREVIEW" in chunk["utf16_preview"]
    assert chunk["entropy_after"] >= chunk["entropy_before"]
    assert chunk["magic_detected"] == "PE/MZ"


def test_scan_dump_xor_unpacked_pe(engine, tmp_path: Path) -> None:
    pe = build_pe32plus_x64(b"\x90\xc3" + b"UNPACKED_PE_PAYLOAD")
    cipher = xor_bytes(pe, 0x5A)
    info = engine.create_session(
        shellcode_hex="90",
        arch="x64",
        base=hex(BASE),
        os="windows",
        abi="win64",
        kind="shellcode",
    )
    sid = info["session_id"]
    session = engine.manager.get(sid)
    allocated = session.stubber._virtual_alloc([0, max(len(pe), 0x2000), 0x3000, 0x40])
    engine.write_memory(allocated, cipher.hex(), session_id=sid)
    # XOR-unpack in place, matching a typical VirtualAlloc + decrypt stub.
    unpacked = xor_bytes(cipher, 0x5A)
    engine.write_memory(allocated, unpacked.hex(), session_id=sid)
    scanned = engine.scan_unpacked_payloads(session_id=sid, min_size=64)
    pe_hits = [item for item in scanned["payloads"] if item["format"] == "PE"]
    assert pe_hits
    hit = next(item for item in pe_hits if int(item["address"], 16) == allocated)
    payload = session.read_memory_raw(allocated, hit["size"])
    assert payload[: len(pe)] == pe
    assert hit["sha256"] == hashlib.sha256(payload).hexdigest()
    assert hit["size"] >= 64
    out = tmp_path / "unpacked.bin"
    dumped = engine.dump_memory_to_file(hex(allocated), len(pe), str(out), session_id=sid)
    assert dumped["sha256"] == hashlib.sha256(pe).hexdigest()
    assert dumped["md5"] == hashlib.md5(pe).hexdigest()
    assert dumped["magic"] == "PE/MZ"
    assert dumped["size"] == len(pe)
    assert out.read_bytes() == pe


def test_find_crypto_patterns_aes_chacha_xor_loop(engine) -> None:
    from tests.helpers import x64_xor_decryptor

    plain = b"CRYPTO_LOOP_TEST"
    cipher = xor_bytes(plain, 0x5A)
    code = x64_xor_decryptor(0x10001000, len(plain), 0x5A)
    info = engine.create_session(
        shellcode_hex=code.hex(),
        arch="x64",
        base=hex(BASE),
        kind="shellcode",
    )
    sid = info["session_id"]
    engine.write_memory(0x10001000, cipher.hex(), session_id=sid)
    aes_sbox = bytes(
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
    engine.write_memory(0x10003000, aes_sbox.hex(), session_id=sid)
    engine.write_memory(0x10003100, b"expand 32-byte k".hex(), session_id=sid)
    engine.trace_start(sid)
    end = BASE + len(code)
    result = engine.emulate_until(session_id=sid, start=hex(BASE), end=hex(end), max_instructions=10000)
    assert result["stop_reason"] == "until"
    engine.trace_stop(sid)
    found = engine.find_crypto_patterns(sid)
    kinds = {item["kind"] for item in found["patterns"]}
    assert "AES S-box" in kinds
    assert "ChaCha20" in kinds
    assert "XOR decryption loop" in kinds
