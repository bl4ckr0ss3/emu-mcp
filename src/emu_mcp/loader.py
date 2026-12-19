"""Shellcode and PE/ELF/Mach-O loaders."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import lief

from emu_mcp.arch import normalize_arch
from emu_mcp.errors import LoadError
from emu_mcp.util import PAGE_SIZE, align_down, align_up

lief.logging.disable()


@dataclass
class SegmentImage:
    name: str
    address: int
    data: bytes
    mem_size: int
    perm: str
    kind: str = "image"


@dataclass
class ImportSymbol:
    name: str
    iat_address: int | None
    library: str | None = None


@dataclass
class ImageSymbol:
    name: str
    address: int
    size: int = 0
    kind: str = "unknown"
    binding: str = "unknown"


@dataclass
class LoadedImage:
    format: str
    arch: str
    os: str
    entry: int
    image_base: int
    segments: list[SegmentImage] = field(default_factory=list)
    imports: list[ImportSymbol] = field(default_factory=list)
    symbols: list[ImageSymbol] = field(default_factory=list)
    path: str | None = None


def detect_shellcode_arch(arch: str | None) -> str:
    return normalize_arch(arch) or "x64"


def load_shellcode(
    data: bytes,
    *,
    arch: str | None = None,
    base: int = 0x10000000,
    os_name: str | None = None,
) -> LoadedImage:
    if not data:
        raise LoadError("Shellcode is empty")
    arch_name = detect_shellcode_arch(arch)
    os_guess = (os_name or "linux").lower()
    return LoadedImage(
        format="shellcode",
        arch=arch_name,
        os=os_guess,
        entry=base,
        image_base=base,
        segments=[
            SegmentImage(
                name="shellcode",
                address=base,
                data=data,
                mem_size=max(len(data), 1),
                perm="rwx",
                kind="code",
            )
        ],
    )


def load_path(path: str | Path, *, arch: str | None = None) -> LoadedImage:
    file_path = Path(path)
    if not file_path.is_file():
        raise LoadError(f"Binary not found: {file_path}")
    return load_bytes(file_path.read_bytes(), path=str(file_path), arch=arch)


def load_bytes(data: bytes, *, path: str | None = None, arch: str | None = None) -> LoadedImage:
    if not data:
        raise LoadError("Binary is empty")
    binary = lief.parse(data)
    if binary is None:
        raise LoadError("Unable to parse binary as PE, ELF, or Mach-O")
    fmt = binary.format
    if fmt == lief.Binary.FORMATS.ELF:
        image = _load_elf(binary, arch=arch)
    elif fmt == lief.Binary.FORMATS.PE:
        image = _load_pe(binary, arch=arch)
    elif fmt == lief.Binary.FORMATS.MACHO:
        image = _load_macho(binary, arch=arch)
    else:
        raise LoadError(f"Unsupported binary format: {fmt}")
    image.path = path
    return image


def _override_arch(detected: str, requested: str | None) -> str:
    if requested:
        normalized = normalize_arch(requested)
        if normalized:
            return normalized
    return detected


def _elf_arch(binary: Any) -> str:
    machine = str(binary.header.machine_type).split(".")[-1].upper()
    mapping = {
        "I386": "x86",
        "X86_64": "x64",
        "ARM": "arm",
        "AARCH64": "arm64",
        "MIPS": "mips",
    }
    if machine not in mapping:
        raise LoadError(f"Unsupported ELF machine: {machine}")
    return mapping[machine]


def _pe_arch(binary: Any) -> str:
    machine = str(binary.header.machine).split(".")[-1].upper()
    mapping = {
        "I386": "x86",
        "AMD64": "x64",
        "ARM": "arm",
        "ARMNT": "arm",
        "ARM64": "arm64",
    }
    if machine not in mapping:
        raise LoadError(f"Unsupported PE machine: {machine}")
    return mapping[machine]


def _macho_arch(binary: Any) -> str:
    cpu = str(binary.header.cpu_type).split(".")[-1].upper()
    mapping = {
        "X86": "x86",
        "I386": "x86",
        "X86_64": "x64",
        "ARM": "arm",
        "ARM64": "arm64",
    }
    if cpu not in mapping:
        raise LoadError(f"Unsupported Mach-O CPU: {cpu}")
    return mapping[cpu]


def _perm_from_flags(readable: bool, writable: bool, executable: bool) -> str:
    perm = ""
    if readable:
        perm += "r"
    if writable:
        perm += "w"
    if executable:
        perm += "x"
    return perm or "r"


def _load_elf(binary: Any, *, arch: str | None) -> LoadedImage:
    detected = _elf_arch(binary)
    arch_name = _override_arch(detected, arch)
    image_base = int(getattr(binary, "imagebase", 0) or 0)
    segments: list[SegmentImage] = []
    for index, segment in enumerate(binary.segments):
        if segment.type != lief.ELF.Segment.TYPE.LOAD:
            continue
        vaddr = int(segment.virtual_address)
        mem_size = int(segment.virtual_size or len(bytes(segment.content)))
        content = bytes(segment.content)
        flags = segment.flags
        readable = bool(flags & lief.ELF.Segment.FLAGS.R)
        writable = bool(flags & lief.ELF.Segment.FLAGS.W)
        executable = bool(flags & lief.ELF.Segment.FLAGS.X)
        segments.append(
            SegmentImage(
                name=f"LOAD{index}",
                address=vaddr,
                data=content,
                mem_size=max(mem_size, len(content)),
                perm=_perm_from_flags(readable, writable, executable),
            )
        )
    if not segments:
        raise LoadError("ELF contains no PT_LOAD segments")
    imports = _elf_imports(binary)
    return LoadedImage(
        format="elf",
        arch=arch_name,
        os="linux",
        entry=int(binary.entrypoint),
        image_base=image_base or min(seg.address for seg in segments),
        segments=segments,
        imports=imports,
        symbols=_collect_symbols(binary),
    )


def _elf_imports(binary: Any) -> list[ImportSymbol]:
    imports: list[ImportSymbol] = []
    seen: set[tuple[str, int | None]] = set()
    relocs = []
    if hasattr(binary, "pltgot_relocations"):
        relocs.extend(list(binary.pltgot_relocations))
    if hasattr(binary, "dynamic_relocations"):
        relocs.extend(list(binary.dynamic_relocations))
    for reloc in relocs:
        symbol = getattr(reloc, "symbol", None)
        name = getattr(symbol, "name", None) if symbol is not None else None
        if not name:
            continue
        addr = int(reloc.address)
        key = (name, addr)
        if key in seen:
            continue
        seen.add(key)
        imports.append(ImportSymbol(name=name, iat_address=addr))
    if not imports and hasattr(binary, "imported_functions"):
        for func in binary.imported_functions:
            name = getattr(func, "name", None)
            if name:
                imports.append(ImportSymbol(name=name, iat_address=None))
    return imports


def _load_pe(binary: Any, *, arch: str | None) -> LoadedImage:
    detected = _pe_arch(binary)
    arch_name = _override_arch(detected, arch)
    image_base = int(binary.optional_header.imagebase)
    segments: list[SegmentImage] = []
    for section in binary.sections:
        va = image_base + int(section.virtual_address)
        content = bytes(section.content)
        virt_size = int(section.virtual_size or len(content))
        chars = int(section.characteristics)
        readable = bool(chars & 0x40000000)
        writable = bool(chars & 0x80000000)
        executable = bool(chars & 0x20000000)
        name = section.name.rstrip("\x00") if isinstance(section.name, str) else str(section.name)
        segments.append(
            SegmentImage(
                name=name or "section",
                address=va,
                data=content,
                mem_size=max(virt_size, len(content)),
                perm=_perm_from_flags(readable or True, writable, executable),
            )
        )
    if not segments:
        raise LoadError("PE contains no sections")
    entry = image_base + int(binary.optional_header.addressof_entrypoint)
    return LoadedImage(
        format="pe",
        arch=arch_name,
        os="windows",
        entry=entry,
        image_base=image_base,
        segments=segments,
        imports=_pe_imports(binary, image_base),
        symbols=_collect_symbols(binary, image_base=image_base),
    )


def _pe_imports(binary: Any, image_base: int) -> list[ImportSymbol]:
    imports: list[ImportSymbol] = []
    if not getattr(binary, "has_imports", False) and not list(getattr(binary, "imports", [])):
        return imports
    for imported in binary.imports:
        library = getattr(imported, "name", None)
        for entry in imported.entries:
            name = entry.name or (f"ordinal_{entry.ordinal}" if getattr(entry, "is_ordinal", False) else None)
            if not name:
                continue
            iat = getattr(entry, "iat_address", None)
            if iat is None:
                iat_rva = getattr(entry, "iat_value", None)
                iat = image_base + int(iat_rva) if iat_rva else None
            else:
                iat = int(iat)
                if iat < image_base:
                    iat += image_base
            imports.append(ImportSymbol(name=name, iat_address=iat, library=library))
    return imports


def _load_macho(binary: Any, *, arch: str | None) -> LoadedImage:
    detected = _macho_arch(binary)
    arch_name = _override_arch(detected, arch)
    segments: list[SegmentImage] = []
    image_base = None
    for segment in binary.segments:
        name = (segment.name or "").rstrip("\x00")
        if name in {"__PAGEZERO", ""} and int(segment.virtual_size) == 0:
            continue
        vmaddr = int(segment.virtual_address)
        vmsize = int(segment.virtual_size)
        if vmsize == 0:
            continue
        content = bytes(segment.content) if hasattr(segment, "content") else b""
        initprot = int(getattr(segment, "init_protection", 7) or 7)
        readable = bool(initprot & 1)
        writable = bool(initprot & 2)
        executable = bool(initprot & 4)
        segments.append(
            SegmentImage(
                name=name or "segment",
                address=vmaddr,
                data=content,
                mem_size=max(vmsize, len(content)),
                perm=_perm_from_flags(readable, writable, executable),
            )
        )
        if image_base is None or vmaddr < image_base:
            if name != "__PAGEZERO":
                image_base = vmaddr
    if not segments:
        raise LoadError("Mach-O contains no mappable segments")
    entry = int(getattr(binary, "entrypoint", 0) or 0)
    if entry == 0:
        text = next((s for s in segments if s.name in {"__TEXT", "__text"}), segments[0])
        entry = text.address
    return LoadedImage(
        format="macho",
        arch=arch_name,
        os="macos",
        entry=entry,
        image_base=image_base or segments[0].address,
        segments=segments,
        imports=_macho_imports(binary),
        symbols=_collect_symbols(binary),
    )


def _macho_imports(binary: Any) -> list[ImportSymbol]:
    imports: list[ImportSymbol] = []
    for attr in ("bindings", "symbol_bindings"):
        if not hasattr(binary, attr):
            continue
        try:
            items = list(getattr(binary, attr))
        except Exception:
            continue
        for item in items:
            symbol = getattr(item, "symbol", None)
            name = getattr(symbol, "name", None) if symbol is not None else getattr(item, "name", None)
            addr = getattr(item, "address", None)
            if name:
                imports.append(ImportSymbol(name=str(name).lstrip("_"), iat_address=int(addr) if addr else None))
        if imports:
            break
    return imports


def _collect_symbols(binary: Any, *, image_base: int = 0) -> list[ImageSymbol]:
    symbols: list[ImageSymbol] = []
    seen: set[tuple[str, int]] = set()
    collections = []
    for attr in ("symbols", "dynamic_symbols", "exported_functions"):
        if hasattr(binary, attr):
            try:
                collections.append(list(getattr(binary, attr)))
            except Exception:
                continue
    for collection in collections:
        for item in collection:
            name = getattr(item, "name", None)
            if not name:
                continue
            address = getattr(item, "value", None)
            if address is None:
                address = getattr(item, "address", 0)
            address = int(address or 0)
            if address and image_base and address < image_base and address < 0x100000:
                address += image_base
            key = (str(name), address)
            if key in seen:
                continue
            seen.add(key)
            kind = str(getattr(item, "type", "unknown")).split(".")[-1].lower()
            binding = str(getattr(item, "binding", "unknown")).split(".")[-1].lower()
            symbols.append(
                ImageSymbol(
                    name=str(name),
                    address=address,
                    size=int(getattr(item, "size", 0) or 0),
                    kind=kind,
                    binding=binding,
                )
            )
    symbols.sort(key=lambda sym: (sym.address, sym.name))
    return symbols


def mapped_span(address: int, size: int) -> tuple[int, int]:
    start = align_down(address, PAGE_SIZE)
    end = align_up(address + max(size, 1), PAGE_SIZE)
    return start, end - start
