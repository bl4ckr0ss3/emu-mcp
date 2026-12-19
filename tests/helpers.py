"""Machine-code samples and minimal PE/ELF/Mach-O fixtures."""

from __future__ import annotations

import struct
from pathlib import Path


def xor_bytes(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


# x86-64 SysV: rsi=buf, rcx=len, al=key. Buffer is placed at buf_addr.
def x64_xor_decryptor(buf_addr: int, length: int, key: int) -> bytes:
    code = bytearray()
    code += b"\x48\xbe" + struct.pack("<Q", buf_addr)  # mov rsi, buf
    code += b"\x48\xc7\xc1" + struct.pack("<I", length)  # mov rcx, len
    loop = len(code)
    code += bytes([0x80, 0x36, key & 0xFF])  # xor byte ptr [rsi], key
    code += b"\x48\xff\xc6"  # inc rsi
    code += b"\x48\xff\xc9"  # dec rcx
    jnz_at = len(code)
    code += b"\x75\x00"  # jnz loop
    rel = loop - (jnz_at + 2)
    code[jnz_at + 1] = rel & 0xFF
    return bytes(code)


def x64_stack_string(text: bytes = b"TENET_OK") -> bytes:
    if len(text) > 24:
        raise ValueError("stack string helper supports up to 24 bytes")
    padded = text + b"\x00"
    while len(padded) % 4:
        padded += b"\x00"
    code = bytearray()
    code += b"\x48\x83\xec\x20"  # sub rsp, 0x20
    for offset in range(0, len(padded), 4):
        chunk = padded[offset : offset + 4]
        imm = struct.unpack("<I", chunk)[0]
        if offset == 0:
            code += b"\xc7\x04\x24" + struct.pack("<I", imm)  # mov dword [rsp], imm
        else:
            code += b"\xc7\x44\x24" + bytes([offset]) + struct.pack("<I", imm)
    return bytes(code)


def x64_call_stub(stub_addr: int) -> bytes:
    # mov rax, stub; call rax
    return b"\x48\xb8" + struct.pack("<Q", stub_addr) + b"\xff\xd0"


def x64_malloc_memcpy(malloc_stub: int, memcpy_stub: int, src: int, size: int) -> bytes:
    code = bytearray()
    # malloc(size)
    code += b"\x48\xc7\xc7" + struct.pack("<I", size)  # mov rdi, size
    code += x64_call_stub(malloc_stub)
    code += b"\x48\x89\xc3"  # mov rbx, rax  ; save dest
    # memcpy(dest, src, size)
    code += b"\x48\x89\xdf"  # mov rdi, rbx
    code += b"\x48\xbe" + struct.pack("<Q", src)  # mov rsi, src
    code += b"\x48\xc7\xc2" + struct.pack("<I", size)  # mov rdx, size
    code += x64_call_stub(memcpy_stub)
    return bytes(code)


def x64_virtualalloc_memcpy(virtualalloc_stub: int, memcpy_stub: int, src: int, size: int) -> bytes:
    """Win64: VirtualAlloc(NULL, size, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE); memcpy."""
    code = bytearray()
    code += b"\x48\x31\xc9"  # xor rcx, rcx
    code += b"\x48\xc7\xc2" + struct.pack("<I", size)  # mov rdx, size
    code += b"\x49\xc7\xc0\x00\x30\x00\x00"  # mov r8, 0x3000
    code += b"\x49\xc7\xc1\x04\x00\x00\x00"  # mov r9, 4
    code += x64_call_stub(virtualalloc_stub)
    code += b"\x48\x89\xc3"  # mov rbx, rax
    # memcpy still uses the session ABI; tests that call this set abi=win64,
    # so pass dest/src/size in rcx/rdx/r8.
    code += b"\x48\x89\xd9"  # mov rcx, rbx
    code += b"\x48\xba" + struct.pack("<Q", src)  # mov rdx, src
    code += b"\x49\xc7\xc0" + struct.pack("<I", size)  # mov r8, size
    code += x64_call_stub(memcpy_stub)
    return bytes(code)


def arm64_xor_decryptor() -> bytes:
    # ldrb w3,[x0]; eor w3,w3,w2; strb w3,[x0]; add x0,x0,#1; subs x1,x1,#1; b.ne loop
    insns = [
        0x39400003,
        0x4A020063,
        0x39000003,
        0x91000400,
        0xF1000421,
        0x54FFFF61,  # b.ne -5 insns; verified/adjusted in tests if needed
    ]
    return b"".join(struct.pack("<I", insn) for insn in insns)


def build_elf64_x64(code: bytes, *, vaddr: int = 0x400000) -> bytes:
    ehdr_size = 64
    phdr_size = 56
    payload_off = ehdr_size + phdr_size
    content = code
    filesz = payload_off + len(content)
    entry = vaddr + payload_off
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        entry,
        ehdr_size,  # e_phoff
        0,
        0,
        ehdr_size,
        phdr_size,
        1,
        0,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R|PF_X
        0,
        vaddr,
        vaddr,
        filesz,
        filesz,
        0x1000,
    )
    blob = ehdr + phdr + content
    return blob


def build_pe32plus_x64(code: bytes, *, image_base: int = 0x140000000) -> bytes:
    """Minimal PE32+ with a single executable .text section."""
    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    text_rva = 0x1000
    file_align = 0x200
    sect_align = 0x1000
    raw_size = (max(len(code), 1) + file_align - 1) & ~(file_align - 1)
    virt_size = len(code)
    size_of_headers = 0x200
    size_of_image = text_rva + ((max(virt_size, raw_size) + sect_align - 1) & ~(sect_align - 1))

    coff = struct.pack(
        "<HHIIIHH",
        0x8664,  # AMD64
        1,  # sections
        0,
        0,
        0,
        0xF0,  # optional header size
        0x22,  # executable | large address aware
    )
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
    opt[2] = 14
    struct.pack_into("<I", opt, 16, text_rva)  # AddressOfEntryPoint
    struct.pack_into("<Q", opt, 24, image_base)
    struct.pack_into("<I", opt, 32, sect_align)
    struct.pack_into("<I", opt, 36, file_align)
    struct.pack_into("<H", opt, 40, 6)  # OS version
    struct.pack_into("<H", opt, 48, 6)
    struct.pack_into("<I", opt, 56, size_of_image)
    struct.pack_into("<I", opt, 60, size_of_headers)
    struct.pack_into("<H", opt, 68, 3)  # console
    struct.pack_into("<Q", opt, 72, 0x100000)  # stack reserve
    struct.pack_into("<Q", opt, 80, 0x1000)
    struct.pack_into("<Q", opt, 88, 0x100000)
    struct.pack_into("<Q", opt, 96, 0x1000)
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes

    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<I", section, 8, virt_size)
    struct.pack_into("<I", section, 12, text_rva)
    struct.pack_into("<I", section, 16, raw_size)
    struct.pack_into("<I", section, 20, size_of_headers)
    struct.pack_into("<I", section, 36, 0x60000020)  # code | execute | read

    header = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + bytes(section)
    header = header.ljust(size_of_headers, b"\x00")
    body = code.ljust(raw_size, b"\x00")
    return header + body


def build_macho64_x64(code: bytes, *, vmaddr: int = 0x100000000) -> bytes:
    header_size = 32
    seg_cmd_size = 72 + 80  # one section
    # LC_UNIXTHREAD for x86_64: cmd, cmdsize, flavor, count, 21*2? 
    # Use LC_MAIN which LIEF understands for entrypoint.
    main_cmd_size = 24
    ncmds = 2
    sizeofcmds = seg_cmd_size + main_cmd_size
    code_off = header_size + sizeofcmds
    # Align code to 8
    pad = (8 - (code_off % 8)) % 8
    code_off += pad
    filesize = code_off + len(code)
    vmsize = 0x1000

    header = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,
        0x01000007,  # CPU_TYPE_X86_64
        3,
        2,  # MH_EXECUTE
        ncmds,
        sizeofcmds,
        0,
        0,
    )
    segname = b"__TEXT".ljust(16, b"\x00")
    segment = struct.pack(
        "<II16sQQQQIIII",
        0x19,  # LC_SEGMENT_64
        seg_cmd_size,
        segname,
        vmaddr,
        vmsize,
        0,
        filesize,
        7,
        5,
        1,
        0,
    )
    sect = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"),
        segname,
        vmaddr + code_off,
        len(code),
        code_off,
        0,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    main = struct.pack("<IIQQ", 0x80000028, main_cmd_size, code_off, 0)
    blob = header + segment + sect + main + (b"\x00" * pad) + code
    return blob


def write_fixture(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path
