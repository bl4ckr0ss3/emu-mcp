"""MCP tool surface for emu-mcp."""

from __future__ import annotations

from typing import Any

from emu_mcp import __version__
from emu_mcp.engine import Engine, get_engine
from emu_mcp.errors import EmuMcpError
from emu_mcp.mcp_compat import create_mcp_server, tool_error_class

INSTRUCTIONS = """emu-mcp is a Unicorn-based emulation and tracing server for reverse engineering.
Create a session from shellcode or a PE/ELF/Mach-O binary, then emulate, snapshot, stub APIs,
diff state to recover decrypted strings, and export Tenet traces for IDA Pro.
Addresses may be integers or hex strings. session_id defaults to the most recent session.
"""

ToolError = tool_error_class()


def _invoke(engine: Engine, method: str, **params: Any) -> dict[str, Any]:
    cleaned = {key: value for key, value in params.items() if value is not None}
    try:
        return engine.dispatch(method, cleaned)
    except EmuMcpError as exc:
        raise ToolError(exc.message) from exc
    except Exception as exc:
        raise ToolError(str(exc)) from exc


def build_mcp_server(engine: Engine | None = None) -> Any:
    engine = engine or get_engine()
    mcp = create_mcp_server("emu-mcp", INSTRUCTIONS, __version__)

    @mcp.tool()
    def create_session(
        shellcode_hex: str | None = None,
        data_hex: str | None = None,
        path: str | None = None,
        arch: str | None = None,
        base: str | None = None,
        os: str | None = None,
        abi: str | None = None,
        kind: str | None = None,
        init_win_env: bool = True,
    ) -> dict[str, Any]:
        """Create an emulation session from shellcode hex or a PE/ELF/Mach-O path/bytes."""
        return _invoke(
            engine,
            "create_session",
            shellcode_hex=shellcode_hex,
            data_hex=data_hex,
            path=path,
            arch=arch,
            base=base,
            os=os,
            abi=abi,
            kind=kind,
            init_win_env=init_win_env,
        )

    @mcp.tool()
    def list_sessions() -> dict[str, Any]:
        """List active emulation sessions."""
        return _invoke(engine, "list_sessions")

    @mcp.tool()
    def close_session(session_id: str | None = None) -> dict[str, Any]:
        """Close an emulation session and release its Unicorn instance."""
        return _invoke(engine, "close_session", session_id=session_id)

    @mcp.tool()
    def get_session_info(session_id: str | None = None) -> dict[str, Any]:
        """Return architecture, entry point, ABI, and PC for a session."""
        return _invoke(engine, "get_session_info", session_id=session_id)

    @mcp.tool()
    def list_symbols(session_id: str | None = None, query: str | None = None) -> dict[str, Any]:
        """List symbols recovered from the loaded PE/ELF/Mach-O image."""
        return _invoke(engine, "list_symbols", session_id=session_id, query=query)

    @mcp.tool()
    def list_imports(session_id: str | None = None) -> dict[str, Any]:
        """List imported APIs and the stub/GOT addresses currently bound to them."""
        return _invoke(engine, "list_imports", session_id=session_id)

    @mcp.tool()
    def emulate_until(
        session_id: str | None = None,
        start: str | None = None,
        end: str | list[str] | None = None,
        stop: str | list[str] | None = None,
        max_instructions: int = 1000000,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Emulate from start until end/stop addresses, a breakpoint, max instructions, or timeout."""
        return _invoke(
            engine,
            "emulate_until",
            session_id=session_id,
            start=start,
            end=end,
            stop=stop,
            max_instructions=max_instructions,
            timeout_ms=timeout_ms,
        )

    @mcp.tool()
    def step(session_id: str | None = None, count: int = 1) -> dict[str, Any]:
        """Single-step N instructions, returning Capstone disassembly and changed registers."""
        return _invoke(engine, "step", session_id=session_id, count=count)

    @mcp.tool()
    def set_breakpoint(address: str, session_id: str | None = None) -> dict[str, Any]:
        """Set an execution breakpoint at address."""
        return _invoke(engine, "set_breakpoint", session_id=session_id, address=address)

    @mcp.tool()
    def remove_breakpoint(address: str, session_id: str | None = None) -> dict[str, Any]:
        """Remove a breakpoint at address."""
        return _invoke(engine, "remove_breakpoint", session_id=session_id, address=address)

    @mcp.tool()
    def list_breakpoints(session_id: str | None = None) -> dict[str, Any]:
        """List breakpoints for a session."""
        return _invoke(engine, "list_breakpoints", session_id=session_id)

    @mcp.tool()
    def read_registers(session_id: str | None = None, names: list[str] | None = None) -> dict[str, Any]:
        """Read general-purpose registers."""
        return _invoke(engine, "read_registers", session_id=session_id, names=names)

    @mcp.tool()
    def write_registers(registers: dict[str, str], session_id: str | None = None) -> dict[str, Any]:
        """Write one or more registers."""
        return _invoke(engine, "write_registers", session_id=session_id, registers=registers)

    @mcp.tool()
    def read_memory(address: str, size: int = 16, session_id: str | None = None) -> dict[str, Any]:
        """Read memory as hex and ASCII."""
        return _invoke(engine, "read_memory", session_id=session_id, address=address, size=size)

    @mcp.tool()
    def write_memory(address: str, data_hex: str, session_id: str | None = None) -> dict[str, Any]:
        """Write hex bytes to memory, auto-mapping pages if needed."""
        return _invoke(engine, "write_memory", session_id=session_id, address=address, data_hex=data_hex)

    @mcp.tool()
    def map_memory(
        address: str,
        size: int,
        session_id: str | None = None,
        perm: str = "rwx",
        name: str = "map",
    ) -> dict[str, Any]:
        """Map a memory region into the emulator."""
        return _invoke(engine, "map_memory", session_id=session_id, address=address, size=size, perm=perm, name=name)

    @mcp.tool()
    def list_memory_regions(session_id: str | None = None) -> dict[str, Any]:
        """List labeled and Unicorn memory regions."""
        return _invoke(engine, "list_memory_regions", session_id=session_id)

    @mcp.tool()
    def search_memory(
        session_id: str | None = None,
        pattern_hex: str | None = None,
        ascii: str | None = None,
        utf16: str | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search mapped memory for a hex pattern (?? wildcards) or ASCII/UTF-16 string."""
        return _invoke(
            engine,
            "search_memory",
            session_id=session_id,
            pattern_hex=pattern_hex,
            ascii=ascii,
            utf16=utf16,
            query=query,
            limit=limit,
        )

    @mcp.tool()
    def extract_strings(
        session_id: str | None = None,
        min_length: int = 4,
        encodings: list[str] | None = None,
        limit: int = 500,
    ) -> dict[str, Any]:
        """Extract ASCII and UTF-16LE strings from mapped memory."""
        return _invoke(
            engine,
            "extract_strings",
            session_id=session_id,
            min_length=min_length,
            encodings=encodings,
            limit=limit,
        )

    @mcp.tool()
    def snapshot_create(session_id: str | None = None) -> dict[str, Any]:
        """Capture registers and mapped memory into a snapshot."""
        return _invoke(engine, "snapshot_create", session_id=session_id)

    @mcp.tool()
    def snapshot_restore(snapshot_id: str, session_id: str | None = None) -> dict[str, Any]:
        """Restore registers and memory from a snapshot."""
        return _invoke(engine, "snapshot_restore", session_id=session_id, snapshot_id=snapshot_id)

    @mcp.tool()
    def snapshot_list(session_id: str | None = None) -> dict[str, Any]:
        """List snapshots for a session."""
        return _invoke(engine, "snapshot_list", session_id=session_id)

    @mcp.tool()
    def diff_state(snapshot_id: str, session_id: str | None = None) -> dict[str, Any]:
        """Diff current registers and memory against a snapshot."""
        return _invoke(engine, "diff_state", session_id=session_id, snapshot_id=snapshot_id)

    @mcp.tool()
    def stub_api(
        name: str,
        session_id: str | None = None,
        address: str | None = None,
        return_value: str | None = None,
        argc: int = 0,
        patch_pointer: str | None = None,
    ) -> dict[str, Any]:
        """Hook an imported or arbitrary address with a built-in or constant-return stub."""
        return _invoke(
            engine,
            "stub_api",
            session_id=session_id,
            name=name,
            address=address,
            return_value=return_value,
            argc=argc,
            patch_pointer=patch_pointer,
        )

    @mcp.tool()
    def list_stubs(session_id: str | None = None) -> dict[str, Any]:
        """List installed API stubs."""
        return _invoke(engine, "list_stubs", session_id=session_id)

    @mcp.tool()
    def get_api_log(session_id: str | None = None) -> dict[str, Any]:
        """Return recorded API stub calls, arguments, and return values."""
        return _invoke(engine, "get_api_log", session_id=session_id)

    @mcp.tool()
    def setup_windows_env(
        session_id: str | None = None,
        image_name: str = "sample.exe",
    ) -> dict[str, Any]:
        """Map synthetic TEB/PEB, PEB_LDR_DATA, and fake DLL export tables for PEB-walking shellcode."""
        return _invoke(engine, "setup_windows_env", session_id=session_id, image_name=image_name)

    @mcp.tool()
    def scan_unpacked_payloads(session_id: str | None = None, min_size: int = 64) -> dict[str, Any]:
        """Scan writable/allocated memory for embedded PE, ELF, or Mach-O payloads."""
        return _invoke(engine, "scan_unpacked_payloads", session_id=session_id, min_size=min_size)

    @mcp.tool()
    def dump_memory_to_file(
        address: str,
        size: int,
        output_path: str,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Dump emulator memory to disk and return hashes plus detected file magic."""
        return _invoke(
            engine,
            "dump_memory_to_file",
            session_id=session_id,
            address=address,
            size=size,
            output_path=output_path,
        )

    @mcp.tool()
    def find_crypto_patterns(session_id: str | None = None) -> dict[str, Any]:
        """Scan memory and trace loops for AES, ChaCha20, SHA-256, MD5, CRC32, RC4, and XOR/ROL/ROR patterns."""
        return _invoke(engine, "find_crypto_patterns", session_id=session_id)

    @mcp.tool()
    def trace_start(session_id: str | None = None) -> dict[str, Any]:
        """Start instruction/memory tracing for Tenet export and summaries."""
        return _invoke(engine, "trace_start", session_id=session_id)

    @mcp.tool()
    def trace_stop(session_id: str | None = None) -> dict[str, Any]:
        """Stop tracing and finalize the last instruction delta."""
        return _invoke(engine, "trace_stop", session_id=session_id)

    @mcp.tool()
    def trace_summary(session_id: str | None = None) -> dict[str, Any]:
        """Return instruction counts, hit counts, hot loops, and dispatcher candidates."""
        return _invoke(engine, "trace_summary", session_id=session_id)

    @mcp.tool()
    def export_tenet(session_id: str | None = None, path: str | None = None) -> dict[str, Any]:
        """Export a Tenet .trace (reg=val,mr=addr:hex,mw=addr:hex) for IDA Pro."""
        return _invoke(engine, "export_tenet", session_id=session_id, path=path)

    @mcp.tool()
    def disassemble(
        session_id: str | None = None,
        address: str | None = None,
        count: int = 8,
    ) -> dict[str, Any]:
        """Disassemble instructions at address or the current PC."""
        return _invoke(engine, "disassemble", session_id=session_id, address=address, count=count)

    @mcp.tool()
    def sync_from_idb(
        arch: str | None = None,
        segments: list[dict[str, Any]] | None = None,
        entry: str | None = None,
        cursor: str | None = None,
        image_base: str | None = None,
        start_ea: str | None = None,
        end_ea: str | None = None,
        path: str | None = None,
        binary_path: str | None = None,
        registers: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Push the current IDA cursor, function bounds, bytes, and optional registers into emu-mcp."""
        return _invoke(
            engine,
            "ida_sync_from_idb",
            arch=arch,
            segments=segments,
            entry=entry,
            cursor=cursor,
            image_base=image_base,
            start_ea=start_ea,
            end_ea=end_ea,
            path=path,
            binary_path=binary_path,
            registers=registers,
            session_id=session_id,
        )

    @mcp.tool()
    def emulate_cursor(
        session_id: str | None = None,
        cursor: str | None = None,
        start: str | None = None,
        end: str | None = None,
        start_ea: str | None = None,
        end_ea: str | None = None,
        max_instructions: int = 1000000,
        timeout_ms: int = 5000,
        min_length: int = 4,
        tenet_path: str | None = None,
    ) -> dict[str, Any]:
        """Emulate the current IDA function or EA range and return comments, names, strings, and a Tenet trace path."""
        return _invoke(
            engine,
            "ida_emulate_cursor",
            session_id=session_id,
            cursor=cursor,
            start=start,
            end=end,
            start_ea=start_ea,
            end_ea=end_ea,
            max_instructions=max_instructions,
            timeout_ms=timeout_ms,
            min_length=min_length,
            tenet_path=tenet_path,
        )

    @mcp.tool()
    def ida_sync(
        arch: str,
        segments: list[dict[str, Any]],
        entry: str | None = None,
        cursor: str | None = None,
        image_base: str | None = None,
    ) -> dict[str, Any]:
        """Create a session from an IDA segment/bytes snapshot."""
        return _invoke(
            engine,
            "ida_sync",
            arch=arch,
            segments=segments,
            entry=entry,
            cursor=cursor,
            image_base=image_base,
        )

    @mcp.tool()
    def ida_writeback(
        session_id: str | None = None,
        snapshot_id: str | None = None,
        min_length: int = 4,
    ) -> dict[str, Any]:
        """Collect decrypted strings, comments, and names for IDA write-back."""
        return _invoke(
            engine,
            "ida_writeback",
            session_id=session_id,
            snapshot_id=snapshot_id,
            min_length=min_length,
        )

    return mcp
