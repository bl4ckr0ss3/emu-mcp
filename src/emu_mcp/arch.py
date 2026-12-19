"""Architecture metadata, register maps, and Capstone/Unicorn bindings."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_ARCH_MIPS,
    CS_ARCH_X86,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_MIPS32,
    Cs,
)
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ARCH_MIPS,
    UC_ARCH_X86,
    UC_MODE_32 as UC_MODE_32,
    UC_MODE_64 as UC_MODE_64,
    UC_MODE_ARM as UC_MODE_ARM,
    UC_MODE_LITTLE_ENDIAN as UC_MODE_LITTLE_ENDIAN,
    UC_MODE_MIPS32 as UC_MODE_MIPS32,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X9,
    UC_ARM64_REG_X10,
    UC_ARM64_REG_X11,
    UC_ARM64_REG_X12,
    UC_ARM64_REG_X13,
    UC_ARM64_REG_X14,
    UC_ARM64_REG_X15,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X17,
    UC_ARM64_REG_X18,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X22,
    UC_ARM64_REG_X23,
    UC_ARM64_REG_X24,
    UC_ARM64_REG_X25,
    UC_ARM64_REG_X26,
    UC_ARM64_REG_X27,
    UC_ARM64_REG_X28,
    UC_ARM64_REG_X29,
    UC_ARM64_REG_X30,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)
from unicorn.mips_const import (
    UC_MIPS_REG_A0,
    UC_MIPS_REG_A1,
    UC_MIPS_REG_A2,
    UC_MIPS_REG_A3,
    UC_MIPS_REG_FP,
    UC_MIPS_REG_GP,
    UC_MIPS_REG_PC,
    UC_MIPS_REG_RA,
    UC_MIPS_REG_SP,
    UC_MIPS_REG_V0,
    UC_MIPS_REG_V1,
    UC_MIPS_REG_ZERO,
    UC_MIPS_REG_AT,
    UC_MIPS_REG_T0,
    UC_MIPS_REG_T1,
    UC_MIPS_REG_T2,
    UC_MIPS_REG_T3,
    UC_MIPS_REG_T4,
    UC_MIPS_REG_T5,
    UC_MIPS_REG_T6,
    UC_MIPS_REG_T7,
    UC_MIPS_REG_T8,
    UC_MIPS_REG_T9,
    UC_MIPS_REG_S0,
    UC_MIPS_REG_S1,
    UC_MIPS_REG_S2,
    UC_MIPS_REG_S3,
    UC_MIPS_REG_S4,
    UC_MIPS_REG_S5,
    UC_MIPS_REG_S6,
    UC_MIPS_REG_S7,
)
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
    UC_X86_REG_FS_BASE,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from emu_mcp.errors import EmuMcpError

ARCH_ALIASES = {
    "x86": "x86",
    "i386": "x86",
    "i686": "x86",
    "x86_32": "x86",
    "ia32": "x86",
    "x64": "x64",
    "x86_64": "x64",
    "amd64": "x64",
    "x86-64": "x64",
    "arm": "arm",
    "arm32": "arm",
    "armel": "arm",
    "armv7": "arm",
    "arm64": "arm64",
    "aarch64": "arm64",
    "armv8": "arm64",
    "mips": "mips",
    "mipsel": "mips",
    "mipseb": "mips",
}


@dataclass(frozen=True)
class ArchSpec:
    name: str
    bits: int
    ptr_size: int
    uc_arch: int
    uc_mode: int
    cs_arch: int
    cs_mode: int
    pc: str
    sp: str
    ret: str
    lr: str | None
    gprs: tuple[str, ...]
    tenet_regs: tuple[str, ...]
    arg_regs: tuple[str, ...]
    ret_insn: bytes
    nop_insn: bytes
    endian: str = "little"


_X86_GPRS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip")
_X64_GPRS = (
    "rax",
    "rbx",
    "rcx",
    "rdx",
    "rsi",
    "rdi",
    "rbp",
    "rsp",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
    "rip",
)
_ARM_GPRS = tuple([f"r{i}" for i in range(13)] + ["sp", "lr", "pc"])
_ARM64_GPRS = tuple([f"x{i}" for i in range(31)] + ["sp", "pc"])
_MIPS_GPRS = (
    "zero",
    "at",
    "v0",
    "v1",
    "a0",
    "a1",
    "a2",
    "a3",
    "t0",
    "t1",
    "t2",
    "t3",
    "t4",
    "t5",
    "t6",
    "t7",
    "s0",
    "s1",
    "s2",
    "s3",
    "s4",
    "s5",
    "s6",
    "s7",
    "t8",
    "t9",
    "gp",
    "sp",
    "fp",
    "ra",
    "pc",
)

SPECS: dict[str, ArchSpec] = {
    "x86": ArchSpec(
        name="x86",
        bits=32,
        ptr_size=4,
        uc_arch=UC_ARCH_X86,
        uc_mode=UC_MODE_32,
        cs_arch=CS_ARCH_X86,
        cs_mode=CS_MODE_32,
        pc="eip",
        sp="esp",
        ret="eax",
        lr=None,
        gprs=_X86_GPRS,
        tenet_regs=_X86_GPRS,
        arg_regs=(),
        ret_insn=b"\xc3",
        nop_insn=b"\x90",
    ),
    "x64": ArchSpec(
        name="x64",
        bits=64,
        ptr_size=8,
        uc_arch=UC_ARCH_X86,
        uc_mode=UC_MODE_64,
        cs_arch=CS_ARCH_X86,
        cs_mode=CS_MODE_64,
        pc="rip",
        sp="rsp",
        ret="rax",
        lr=None,
        gprs=_X64_GPRS,
        tenet_regs=_X64_GPRS,
        arg_regs=("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
        ret_insn=b"\xc3",
        nop_insn=b"\x90",
    ),
    "arm": ArchSpec(
        name="arm",
        bits=32,
        ptr_size=4,
        uc_arch=UC_ARCH_ARM,
        uc_mode=UC_MODE_ARM,
        cs_arch=CS_ARCH_ARM,
        cs_mode=CS_MODE_ARM,
        pc="pc",
        sp="sp",
        ret="r0",
        lr="lr",
        gprs=_ARM_GPRS,
        tenet_regs=_ARM_GPRS,
        arg_regs=("r0", "r1", "r2", "r3"),
        ret_insn=b"\x1e\xff\x2f\xe1",  # bx lr
        nop_insn=b"\x00\x00\xa0\xe1",  # mov r0, r0
    ),
    "arm64": ArchSpec(
        name="arm64",
        bits=64,
        ptr_size=8,
        uc_arch=UC_ARCH_ARM64,
        uc_mode=UC_MODE_ARM,
        cs_arch=CS_ARCH_ARM64,
        cs_mode=CS_MODE_LITTLE_ENDIAN,
        pc="pc",
        sp="sp",
        ret="x0",
        lr="lr",
        gprs=_ARM64_GPRS,
        tenet_regs=tuple([f"x{i}" for i in range(29)] + ["fp", "lr", "sp", "pc"]),
        arg_regs=tuple(f"x{i}" for i in range(8)),
        ret_insn=b"\xc0\x03\x5f\xd6",  # ret
        nop_insn=b"\x1f\x20\x03\xd5",  # nop
    ),
    "mips": ArchSpec(
        name="mips",
        bits=32,
        ptr_size=4,
        uc_arch=UC_ARCH_MIPS,
        uc_mode=UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN,
        cs_arch=CS_ARCH_MIPS,
        cs_mode=CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN,
        pc="pc",
        sp="sp",
        ret="v0",
        lr="ra",
        gprs=_MIPS_GPRS,
        tenet_regs=_MIPS_GPRS,
        arg_regs=("a0", "a1", "a2", "a3"),
        ret_insn=b"\x08\x00\xe0\x03\x00\x00\x00\x00",  # jr ra; nop
        nop_insn=b"\x00\x00\x00\x00",
    ),
}

_REG_IDS: dict[str, dict[str, int]] = {
    "x86": {
        "eax": UC_X86_REG_EAX,
        "ebx": UC_X86_REG_EBX,
        "ecx": UC_X86_REG_ECX,
        "edx": UC_X86_REG_EDX,
        "esi": UC_X86_REG_ESI,
        "edi": UC_X86_REG_EDI,
        "ebp": UC_X86_REG_EBP,
        "esp": UC_X86_REG_ESP,
        "eip": UC_X86_REG_EIP,
        "fs_base": UC_X86_REG_FS_BASE,
    },
    "x64": {
        "rax": UC_X86_REG_RAX,
        "rbx": UC_X86_REG_RBX,
        "rcx": UC_X86_REG_RCX,
        "rdx": UC_X86_REG_RDX,
        "rsi": UC_X86_REG_RSI,
        "rdi": UC_X86_REG_RDI,
        "rbp": UC_X86_REG_RBP,
        "rsp": UC_X86_REG_RSP,
        "r8": UC_X86_REG_R8,
        "r9": UC_X86_REG_R9,
        "r10": UC_X86_REG_R10,
        "r11": UC_X86_REG_R11,
        "r12": UC_X86_REG_R12,
        "r13": UC_X86_REG_R13,
        "r14": UC_X86_REG_R14,
        "r15": UC_X86_REG_R15,
        "rip": UC_X86_REG_RIP,
        "gs_base": UC_X86_REG_GS_BASE,
        "fs_base": UC_X86_REG_FS_BASE,
        # 32-bit aliases
        "eax": UC_X86_REG_EAX,
        "ebx": UC_X86_REG_EBX,
        "ecx": UC_X86_REG_ECX,
        "edx": UC_X86_REG_EDX,
        "esi": UC_X86_REG_ESI,
        "edi": UC_X86_REG_EDI,
        "ebp": UC_X86_REG_EBP,
        "esp": UC_X86_REG_ESP,
        "eip": UC_X86_REG_EIP,
    },
    "arm": {
        **{f"r{i}": getattr(__import__("unicorn.arm_const", fromlist=["x"]), f"UC_ARM_REG_R{i}") for i in range(13)},
        "sp": UC_ARM_REG_SP,
        "lr": UC_ARM_REG_LR,
        "pc": UC_ARM_REG_PC,
        "r13": UC_ARM_REG_SP,
        "r14": UC_ARM_REG_LR,
        "r15": UC_ARM_REG_PC,
    },
    "arm64": {
        **{f"x{i}": globals()[f"UC_ARM64_REG_X{i}"] for i in range(29)},
        "x29": UC_ARM64_REG_X29,
        "x30": UC_ARM64_REG_X30,
        "fp": UC_ARM64_REG_X29,
        "lr": UC_ARM64_REG_LR,
        "sp": UC_ARM64_REG_SP,
        "pc": UC_ARM64_REG_PC,
        "w0": UC_ARM64_REG_W0,
    },
    "mips": {
        "zero": UC_MIPS_REG_ZERO,
        "at": UC_MIPS_REG_AT,
        "v0": UC_MIPS_REG_V0,
        "v1": UC_MIPS_REG_V1,
        "a0": UC_MIPS_REG_A0,
        "a1": UC_MIPS_REG_A1,
        "a2": UC_MIPS_REG_A2,
        "a3": UC_MIPS_REG_A3,
        "t0": UC_MIPS_REG_T0,
        "t1": UC_MIPS_REG_T1,
        "t2": UC_MIPS_REG_T2,
        "t3": UC_MIPS_REG_T3,
        "t4": UC_MIPS_REG_T4,
        "t5": UC_MIPS_REG_T5,
        "t6": UC_MIPS_REG_T6,
        "t7": UC_MIPS_REG_T7,
        "s0": UC_MIPS_REG_S0,
        "s1": UC_MIPS_REG_S1,
        "s2": UC_MIPS_REG_S2,
        "s3": UC_MIPS_REG_S3,
        "s4": UC_MIPS_REG_S4,
        "s5": UC_MIPS_REG_S5,
        "s6": UC_MIPS_REG_S6,
        "s7": UC_MIPS_REG_S7,
        "t8": UC_MIPS_REG_T8,
        "t9": UC_MIPS_REG_T9,
        "gp": UC_MIPS_REG_GP,
        "sp": UC_MIPS_REG_SP,
        "fp": UC_MIPS_REG_FP,
        "ra": UC_MIPS_REG_RA,
        "pc": UC_MIPS_REG_PC,
    },
}


def normalize_arch(name: str | None) -> str | None:
    if name is None:
        return None
    key = str(name).strip().lower().replace(" ", "")
    if key in ("auto", ""):
        return None
    if key not in ARCH_ALIASES:
        raise EmuMcpError(f"Unsupported architecture: {name}", code="unsupported_arch")
    return ARCH_ALIASES[key]


def get_spec(arch: str) -> ArchSpec:
    normalized = normalize_arch(arch)
    if normalized is None:
        raise EmuMcpError("Architecture is required", code="unsupported_arch")
    return SPECS[normalized]


def reg_id(arch: str, name: str) -> int:
    spec_name = normalize_arch(arch)
    if spec_name is None:
        raise EmuMcpError("Architecture is required", code="unsupported_arch")
    key = name.strip().lower()
    table = _REG_IDS[spec_name]
    if key not in table:
        raise EmuMcpError(f"Unknown register {name!r} for {spec_name}", code="unknown_register")
    return table[key]


def make_emulator(arch: str) -> Uc:
    spec = get_spec(arch)
    return Uc(spec.uc_arch, spec.uc_mode)


def make_disassembler(arch: str) -> Cs:
    spec = get_spec(arch)
    md = Cs(spec.cs_arch, spec.cs_mode)
    md.detail = False
    return md


def default_abi(arch: str, os_name: str | None) -> str:
    arch = normalize_arch(arch) or "x64"
    os_name = (os_name or "").lower()
    if arch == "x64":
        return "win64" if os_name in {"windows", "win", "win64", "pe"} else "sysv64"
    if arch == "x86":
        return "stdcall" if os_name in {"windows", "win", "win32", "pe"} else "cdecl"
    if arch == "arm64":
        return "aapcs64"
    if arch == "arm":
        return "aapcs"
    return "mips_o32"


def win64_arg_regs() -> tuple[str, ...]:
    return ("rcx", "rdx", "r8", "r9")


def iter_gprs(arch: str) -> Iterable[str]:
    return get_spec(arch).gprs
