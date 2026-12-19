"""Shared exception types."""

from __future__ import annotations


class EmuMcpError(Exception):
    """Base error for emulation, loading, and session operations."""

    def __init__(self, message: str, code: str = "error") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class SessionNotFound(EmuMcpError):
    def __init__(self, session_id: str) -> None:
        message = (
            f"Unknown session: {session_id}"
            if session_id
            else "No active session. Use list_sessions to check which sessions are open."
        )
        super().__init__(message, code="session_not_found")


class LoadError(EmuMcpError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="load_error")


class MemoryFault(EmuMcpError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="memory_fault")


class SnapshotNotFound(EmuMcpError):
    def __init__(self, snapshot_id: str) -> None:
        super().__init__(f"Unknown snapshot: {snapshot_id}", code="snapshot_not_found")
