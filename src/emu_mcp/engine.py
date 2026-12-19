"""High-level facade used by the MCP server and IDA HTTP bridge."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from emu_mcp.analysis import dump_memory_to_file, find_crypto_patterns, scan_unpacked_payloads
from emu_mcp.errors import EmuMcpError
from emu_mcp.manager import SessionManager
from emu_mcp.stubber import BUILTIN_STUBS
from emu_mcp.util import parse_addr_list, parse_bytes, parse_int, parse_optional_int


def _as_bool(value: Any, *, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


class Engine:
    def __init__(self, manager: SessionManager | None = None) -> None:
        self.manager = manager or SessionManager()

    def dispatch(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = dict(params or {})
        handler = getattr(self, method, None)
        if handler is None or method.startswith("_") or not callable(handler):
            raise EmuMcpError(f"Unknown method: {method}", code="unknown_method")
        result = handler(**params)
        if isinstance(result, dict):
            result.setdefault("ok", True)
            return result
        return {"ok": True, "result": result}

    def _session(self, session_id: str | None = None):
        return self.manager.get(session_id)

    def create_session(
        self,
        shellcode_hex: str | None = None,
        data_hex: str | None = None,
        path: str | None = None,
        arch: str | None = None,
        base: Any = None,
        os: str | None = None,
        abi: str | None = None,
        kind: str | None = None,
        init_win_env: Any = True,
        **_: Any,
    ) -> dict[str, Any]:
        try:
            session = self.manager.create(
                shellcode_hex=shellcode_hex,
                data_hex=data_hex,
                path=path,
                arch=arch,
                base=base,
                os_name=os,
                abi=abi,
                kind=kind,
                init_win_env=_as_bool(init_win_env, default=True),
            )
        except ValueError as exc:
            raise EmuMcpError(str(exc), code="invalid_argument") from exc
        return session.info()

    def list_sessions(self, **_: Any) -> dict[str, Any]:
        return {"sessions": self.manager.list()}

    def close_session(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self.manager.close(session_id)

    def get_session_info(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).info()

    def list_symbols(
        self,
        session_id: str | None = None,
        query: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        return self._session(session_id).list_symbols(query)

    def list_imports(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).list_imports()

    def emulate_until(
        self,
        session_id: str | None = None,
        start: Any = None,
        end: Any = None,
        stop: Any = None,
        max_instructions: Any = 1_000_000,
        timeout_ms: Any = 5_000,
        timeout: Any = None,
        **_: Any,
    ) -> dict[str, Any]:
        session = self._session(session_id)
        stops = parse_addr_list(end, field="end") + parse_addr_list(stop, field="stop")
        timeout_val = parse_int(timeout if timeout is not None else timeout_ms, field="timeout_ms")
        return session.emulate_until(
            start=parse_optional_int(start, field="start"),
            end=stops or None,
            max_instructions=parse_int(max_instructions, field="max_instructions"),
            timeout_ms=timeout_val,
        )

    def step(self, session_id: str | None = None, count: Any = 1, n: Any = None, **_: Any) -> dict[str, Any]:
        session = self._session(session_id)
        steps = n if n is not None else count
        return session.step(parse_int(steps, field="count"))

    def set_breakpoint(self, address: Any, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).set_breakpoint(parse_int(address, field="address"))

    def remove_breakpoint(self, address: Any, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).remove_breakpoint(parse_int(address, field="address"))

    def list_breakpoints(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).list_breakpoints()

    def read_registers(
        self,
        session_id: str | None = None,
        names: list[str] | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        regs = self._session(session_id).read_registers(names)
        return {"registers": {k: hex(v) for k, v in regs.items()}}

    def write_registers(
        self,
        registers: dict[str, Any],
        session_id: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        written = self._session(session_id).write_registers(registers)
        return {"registers": {k: hex(v) for k, v in written.items()}}

    def read_memory(
        self,
        address: Any,
        size: Any = 16,
        session_id: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        return self._session(session_id).read_memory(parse_int(address, field="address"), parse_int(size, field="size"))

    def write_memory(
        self,
        address: Any,
        data_hex: str | None = None,
        data: Any = None,
        session_id: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        blob = parse_bytes(data_hex if data_hex is not None else data, field="data")
        return self._session(session_id).write_memory(parse_int(address, field="address"), blob)

    def map_memory(
        self,
        address: Any,
        size: Any,
        session_id: str | None = None,
        perm: str = "rwx",
        name: str = "map",
        **_: Any,
    ) -> dict[str, Any]:
        return self._session(session_id).map_region(
            parse_int(address, field="address"),
            parse_int(size, field="size"),
            name=name,
            perm=perm,
        )

    def list_memory_regions(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).list_memory_regions()

    def search_memory(
        self,
        session_id: str | None = None,
        pattern_hex: str | None = None,
        ascii: str | None = None,
        utf16: str | None = None,
        query: str | None = None,
        limit: Any = 100,
        **_: Any,
    ) -> dict[str, Any]:
        ascii_text = ascii or query
        return self._session(session_id).search_memory(
            pattern_hex=pattern_hex,
            ascii_text=ascii_text,
            utf16_text=utf16,
            limit=parse_int(limit, field="limit"),
        )

    def extract_strings(
        self,
        session_id: str | None = None,
        min_length: Any = 4,
        encodings: list[str] | None = None,
        limit: Any = 500,
        **_: Any,
    ) -> dict[str, Any]:
        return self._session(session_id).extract_strings(
            min_length=parse_int(min_length, field="min_length"),
            encodings=encodings,
            limit=parse_int(limit, field="limit"),
        )

    def snapshot_create(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).snapshot_create()

    def snapshot_restore(self, snapshot_id: str, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).snapshot_restore(snapshot_id)

    def snapshot_list(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).snapshot_list()

    def diff_state(self, snapshot_id: str, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).diff_state(snapshot_id)

    def stub_api(
        self,
        name: str,
        session_id: str | None = None,
        address: Any = None,
        return_value: Any = None,
        argc: Any = 0,
        patch_pointer: Any = None,
        **_: Any,
    ) -> dict[str, Any]:
        session = self._session(session_id)
        stub = session.stubber.install(
            name,
            address=parse_optional_int(address, field="address"),
            return_value=parse_optional_int(return_value, field="return_value"),
            argc=parse_int(argc or 0, field="argc"),
            patch_pointer=parse_optional_int(patch_pointer, field="patch_pointer"),
        )
        return {
            "name": stub.name,
            "address": hex(stub.address),
            "kind": stub.kind,
            "builtins": list(BUILTIN_STUBS),
        }

    def list_stubs(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return {"stubs": self._session(session_id).stubber.list_stubs()}

    def get_api_log(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        log = self._session(session_id).stubber.get_log()
        return {"calls": log, "count": len(log)}

    def setup_windows_env(
        self,
        session_id: str | None = None,
        image_name: str = "sample.exe",
        **_: Any,
    ) -> dict[str, Any]:
        session = self._session(session_id)
        result = session.setup_windows_env(image_name=image_name or "sample.exe")
        result["session_id"] = session.session_id
        return result

    def scan_unpacked_payloads(
        self,
        session_id: str | None = None,
        min_size: Any = 64,
        **_: Any,
    ) -> dict[str, Any]:
        session = self._session(session_id)
        return scan_unpacked_payloads(session, min_size=parse_int(min_size, field="min_size"))

    def dump_memory_to_file(
        self,
        address: Any,
        size: Any,
        output_path: str,
        session_id: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        session = self._session(session_id)
        return dump_memory_to_file(
            session,
            parse_int(address, field="address"),
            parse_int(size, field="size"),
            output_path,
        )

    def find_crypto_patterns(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return find_crypto_patterns(self._session(session_id))

    def trace_start(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).trace_start()

    def trace_stop(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).trace_stop()

    def trace_summary(self, session_id: str | None = None, **_: Any) -> dict[str, Any]:
        return self._session(session_id).trace_summary()

    def export_tenet(
        self,
        session_id: str | None = None,
        path: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        result = self._session(session_id).export_tenet()
        if path:
            Path(path).write_text(result["trace"], encoding="utf-8")
            result["path"] = path
        return result

    def disassemble(
        self,
        session_id: str | None = None,
        address: Any = None,
        count: Any = 8,
        **_: Any,
    ) -> dict[str, Any]:
        session = self._session(session_id)
        addr = parse_optional_int(address, field="address")
        if addr is None:
            addr = session.read_register(session.spec.pc)
        return {"instructions": session.disassemble(addr, parse_int(count, field="count"))}

    def ida_sync(
        self,
        arch: str,
        segments: list[dict[str, Any]],
        entry: Any = None,
        cursor: Any = None,
        image_base: Any = None,
        session_id: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Create or refresh a session from an IDA snapshot of segments/bytes."""
        if not segments:
            raise EmuMcpError("IDA sync requires at least one segment", code="invalid_argument")
        # Build a shellcode-like session by mapping each segment independently.
        first = segments[0]
        base = parse_optional_int(image_base, field="image_base")
        if base is None:
            base = parse_int(first.get("start") or first.get("address"), field="start")
        entry_addr = parse_optional_int(entry, field="entry") or parse_optional_int(cursor, field="cursor") or base
        # Create an empty-ish session from a single NOP so runtime maps exist, then overlay IDA bytes.
        nop = {
            "x86": "90",
            "x64": "90",
            "arm": "00f020e3",
            "arm64": "1f2003d5",
            "mips": "00000000",
        }.get((arch or "x64").lower(), "90")
        session = self.manager.create(shellcode_hex=nop, arch=arch, base=entry_addr, kind="shellcode")
        for segment in segments:
            start = parse_int(segment.get("start") or segment.get("address"), field="start")
            data_hex = segment.get("bytes_hex") or segment.get("data_hex") or segment.get("hex") or ""
            data = parse_bytes(data_hex, field="bytes_hex") if data_hex else b""
            size = parse_optional_int(segment.get("size"), field="size") or len(data) or 1
            session.map_region(start, size, name=str(segment.get("name") or "ida"), perm=str(segment.get("perm") or "rwx"), kind="ida")
            if data:
                session.write_memory_raw(start, data)
        session.image.entry = entry_addr
        session.write_register(session.spec.pc, entry_addr)
        registers = kwargs.get("registers") or {}
        if isinstance(registers, dict) and registers:
            session.write_registers(registers)
        info = session.info()
        info["cursor"] = hex(parse_optional_int(cursor, field="cursor") or entry_addr)
        info["synced_segments"] = len(segments)
        start_ea = parse_optional_int(kwargs.get("start_ea"), field="start_ea")
        end_ea = parse_optional_int(kwargs.get("end_ea"), field="end_ea")
        if start_ea is not None:
            info["start_ea"] = hex(start_ea)
        if end_ea is not None:
            info["end_ea"] = hex(end_ea)
        path = kwargs.get("path") or kwargs.get("binary_path")
        if path:
            info["path"] = str(path)
            session.image.path = str(path)
        return info

    def ida_sync_from_idb(
        self,
        arch: str | None = None,
        segments: list[dict[str, Any]] | None = None,
        entry: Any = None,
        cursor: Any = None,
        image_base: Any = None,
        start_ea: Any = None,
        end_ea: Any = None,
        path: str | None = None,
        binary_path: str | None = None,
        registers: dict[str, Any] | None = None,
        session_id: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Push the current IDA cursor, function bounds, and bytes into emu-mcp."""
        if not segments and path:
            loaded = self.create_session(path=path, arch=arch, init_win_env=True)
            session = self._session(loaded["session_id"])
            cursor_addr = parse_optional_int(cursor, field="cursor") or session.image.entry
            session.write_register(session.spec.pc, cursor_addr)
            if registers:
                session.write_registers(registers)
            info = session.info()
            info["cursor"] = hex(cursor_addr)
            if start_ea is not None:
                info["start_ea"] = hex(parse_int(start_ea, field="start_ea"))
            if end_ea is not None:
                info["end_ea"] = hex(parse_int(end_ea, field="end_ea"))
            return info
        if not segments:
            raise EmuMcpError("sync_from_idb requires segments or a binary path", code="invalid_argument")
        return self.ida_sync(
            arch=arch or "x64",
            segments=segments,
            entry=entry or start_ea or cursor,
            cursor=cursor,
            image_base=image_base,
            session_id=session_id,
            start_ea=start_ea,
            end_ea=end_ea,
            path=path or binary_path,
            registers=registers,
            **kwargs,
        )

    def ida_emulate_cursor(
        self,
        session_id: str | None = None,
        cursor: Any = None,
        start: Any = None,
        end: Any = None,
        start_ea: Any = None,
        end_ea: Any = None,
        max_instructions: Any = 1_000_000,
        timeout_ms: Any = 5_000,
        min_length: Any = 4,
        tenet_path: str | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        """Emulate the current IDA function/EA range and return annotation payloads."""
        session = self._session(session_id)
        start_addr = (
            parse_optional_int(start, field="start")
            or parse_optional_int(start_ea, field="start_ea")
            or parse_optional_int(cursor, field="cursor")
            or session.read_register(session.spec.pc)
        )
        end_addr = parse_optional_int(end, field="end") or parse_optional_int(end_ea, field="end_ea")
        snap = session.snapshot_create()
        session.trace_start()
        emulation = session.emulate_until(
            start=start_addr,
            end=end_addr,
            max_instructions=parse_int(max_instructions, field="max_instructions"),
            timeout_ms=parse_int(timeout_ms, field="timeout_ms"),
        )
        session.trace_stop()
        diff = session.diff_state(snap["snapshot_id"])
        strings = session.extract_strings(min_length=parse_int(min_length, field="min_length"))
        api_log = session.stubber.get_log()
        comments: list[dict[str, Any]] = []
        names: list[dict[str, Any]] = []
        decrypted: list[dict[str, Any]] = []
        for item in strings["strings"]:
            text = f"emu-mcp: {item['encoding']} {item['value']!r}"
            comments.append(
                {
                    "ea": item["address"],
                    "address": item["address"],
                    "text": text,
                    "comment": text,
                    "repeatable": True,
                }
            )
            safe = "".join(ch if ch.isalnum() else "_" for ch in item["value"])[:32]
            if safe:
                names.append({"ea": item["address"], "address": item["address"], "name": f"str_{safe}"})
            decrypted.append(item)
        for call in api_log:
            site = call.get("caller_pc") or call.get("pc")
            detail = call.get("details") or {}
            extra = ""
            if detail.get("lpCmdLine"):
                extra = f" cmd={detail['lpCmdLine']!r}"
            elif detail.get("lpProcName"):
                extra = f" proc={detail['lpProcName']!r}"
            text = f"emu-mcp: {call['name']} -> {call['return_value']}{extra}"
            comments.append(
                {
                    "ea": site,
                    "address": site,
                    "text": text,
                    "comment": text,
                    "repeatable": True,
                }
            )
        tenet = session.export_tenet()
        if not tenet_path:
            handle = tempfile.NamedTemporaryFile(prefix="emu-mcp-", suffix=".trace", delete=False)
            tenet_path = handle.name
            handle.close()
        Path(tenet_path).write_text(tenet["trace"], encoding="utf-8")
        return {
            "session_id": session.session_id,
            "snapshot_id": snap["snapshot_id"],
            "emulation": emulation,
            "diff": diff,
            "api_log": api_log,
            "comments": comments,
            "names": names,
            "decrypted_strings": decrypted,
            "strings": decrypted,
            "tenet_trace_path": tenet_path,
        }

    def ida_writeback(
        self,
        session_id: str | None = None,
        snapshot_id: str | None = None,
        min_length: Any = 4,
        **_: Any,
    ) -> dict[str, Any]:
        session = self._session(session_id)
        strings = session.extract_strings(min_length=parse_int(min_length, field="min_length"))
        diff = session.diff_state(snapshot_id) if snapshot_id else None
        comments = []
        names = []
        for item in strings["strings"]:
            comments.append(
                {
                    "address": item["address"],
                    "comment": f"emu-mcp: {item['encoding']} {item['value']!r}",
                    "repeatable": True,
                }
            )
            safe = "".join(ch if ch.isalnum() else "_" for ch in item["value"])[:32]
            if safe:
                names.append({"address": item["address"], "name": f"str_{safe}"})
        return {
            "session_id": session.session_id,
            "strings": strings["strings"],
            "comments": comments,
            "names": names,
            "diff": diff,
        }


ENGINE = Engine()


def get_engine() -> Engine:
    return ENGINE
