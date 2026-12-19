"""Multi-session manager."""

from __future__ import annotations

import threading
from typing import Any

from emu_mcp.errors import LoadError, SessionNotFound
from emu_mcp.loader import LoadedImage, load_bytes, load_path, load_shellcode
from emu_mcp.session import EmulationSession
from emu_mcp.util import parse_bytes, parse_optional_int


class SessionManager:
    def __init__(self) -> None:
        self._sessions: dict[str, EmulationSession] = {}
        self._lock = threading.RLock()
        self._counter = 0
        self.default_session_id: str | None = None

    def create(
        self,
        *,
        shellcode_hex: str | None = None,
        data_hex: str | None = None,
        path: str | None = None,
        arch: str | None = None,
        base: int | str | None = None,
        os_name: str | None = None,
        abi: str | None = None,
        kind: str | None = None,
        init_win_env: bool = True,
    ) -> EmulationSession:
        image = self._load_image(
            shellcode_hex=shellcode_hex,
            data_hex=data_hex,
            path=path,
            arch=arch,
            base=base,
            os_name=os_name,
            kind=kind,
        )
        with self._lock:
            self._counter += 1
            session_id = f"emu-{self._counter}"
            session = EmulationSession(session_id, image, abi=abi, init_win_env=bool(init_win_env))
            self._sessions[session_id] = session
            self.default_session_id = session_id
            return session

    def _load_image(
        self,
        *,
        shellcode_hex: str | None,
        data_hex: str | None,
        path: str | None,
        arch: str | None,
        base: int | str | None,
        os_name: str | None,
        kind: str | None,
    ) -> LoadedImage:
        kind_name = (kind or "").lower()
        if path:
            return load_path(path, arch=arch)
        blob_hex = shellcode_hex or data_hex
        if not blob_hex:
            raise LoadError("Provide path, shellcode_hex, or data_hex")
        blob = parse_bytes(blob_hex, field="data")
        if kind_name in {"binary", "pe", "elf", "macho"} or (
            kind_name != "shellcode" and blob[:4] in {b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
        ) or (kind_name != "shellcode" and blob[:2] == b"MZ"):
            return load_bytes(blob, arch=arch)
        load_base = parse_optional_int(base, field="base") or 0x10000000
        return load_shellcode(blob, arch=arch, base=load_base, os_name=os_name)

    def get(self, session_id: str | None = None) -> EmulationSession:
        sid = session_id or self.default_session_id
        if not sid:
            raise SessionNotFound(session_id or "")
        with self._lock:
            session = self._sessions.get(sid)
        if session is None:
            raise SessionNotFound(sid)
        self.default_session_id = sid
        return session

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            sessions = list(self._sessions.values())
        return [session.info() for session in sessions]

    def close(self, session_id: str | None = None) -> dict[str, Any]:
        session = self.get(session_id)
        sid = session.session_id
        with self._lock:
            self._sessions.pop(sid, None)
            if self.default_session_id == sid:
                self.default_session_id = next(iter(self._sessions), None)
        session.close()
        return {"closed": sid}

    def close_all(self) -> None:
        with self._lock:
            ids = list(self._sessions)
        for sid in ids:
            self.close(sid)
