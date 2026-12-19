"""IDA Pro 9.x plugin: push the active IDB into emu-mcp and write results back.

Install by copying this file and protocol.py into IDA's plugins directory, then
start `emu-mcp` so the HTTP bridge is listening on 127.0.0.1:8741.
"""

from __future__ import annotations

from typing import Any

from emu_mcp_protocol import (
    DEFAULT_BRIDGE,
    BridgeClient,
    IdaBackend,
    emulate_cursor,
    emulate_range,
    normalize_arch,
    sync_idb,
)

PLUGIN_NAME = "emu-mcp"
PLUGIN_HOTKEY = "Ctrl-Shift-E"
_SESSION: dict[str, Any] = {"id": None, "url": DEFAULT_BRIDGE}


def _ida_available() -> bool:
    try:
        import ida_idaapi  # noqa: F401
    except ImportError:
        return False
    return True


class RealIdaBackend:
    """Thin adapter over IDA 9.x Python APIs."""

    def imagebase(self) -> int:
        import ida_nalt

        return int(ida_nalt.get_imagebase())

    def cursor(self) -> int:
        import ida_kernwin

        ea = ida_kernwin.get_screen_ea()
        return int(ea)

    def architecture(self) -> str:
        import ida_ida

        proc = ida_ida.inf_get_procname()
        bits = 64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16
        if hasattr(ida_ida, "inf_is_64bit") and ida_ida.inf_is_64bit():
            bits = 64
        return normalize_arch(proc, bits)

    def function_bounds(self, ea: int) -> tuple[int, int] | None:
        import ida_funcs

        func = ida_funcs.get_func(ea)
        if not func:
            return None
        return int(func.start_ea), int(func.end_ea)

    def segments(self) -> list[dict[str, Any]]:
        import ida_segment

        items: list[dict[str, Any]] = []
        seg = ida_segment.get_first_seg()
        while seg:
            perm = ""
            perm += "r" if seg.perm & 4 else ""
            perm += "w" if seg.perm & 2 else ""
            perm += "x" if seg.perm & 1 else ""
            items.append(
                {
                    "name": ida_segment.get_segm_name(seg),
                    "start": int(seg.start_ea),
                    "end": int(seg.end_ea),
                    "perm": perm or "rwx",
                }
            )
            seg = ida_segment.get_next_seg(seg.start_ea)
        return items

    def get_bytes(self, ea: int, size: int) -> bytes:
        import ida_bytes

        data = ida_bytes.get_bytes(ea, size)
        return data or b""

    def set_comment(self, ea: int, text: str, repeatable: bool = True) -> None:
        import ida_bytes

        ida_bytes.set_cmt(ea, text, repeatable)

    def set_name(self, ea: int, name: str) -> None:
        import ida_name

        ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_FORCE)

    def message(self, text: str) -> None:
        import ida_kernwin

        ida_kernwin.msg(text)

    def input_path(self) -> str:
        import ida_nalt

        return str(ida_nalt.get_input_file_path() or "")


def _backend() -> IdaBackend:
    return RealIdaBackend()


def _client() -> BridgeClient:
    return BridgeClient(_SESSION["url"])


def _ask_url() -> str:
    import ida_kernwin

    url = ida_kernwin.ask_str(_SESSION["url"], 0, "emu-mcp IDA bridge URL")
    if url:
        _SESSION["url"] = url
    return _SESSION["url"]


def action_sync() -> None:
    backend = _backend()
    _ask_url()
    result = sync_idb(backend, _client())
    _SESSION["id"] = result.get("session_id")


def action_emulate_function() -> None:
    backend = _backend()
    if not _SESSION.get("id"):
        action_sync()
    result = emulate_cursor(backend, _client(), _SESSION["id"])
    strings = result.get("decrypted_strings") or []
    backend.message(
        f"[emu-mcp] Emulate current function: {len(strings)} decrypted strings, "
        f"trace={result.get('tenet_trace_path')}\n"
    )


def action_export_tenet() -> None:
    backend = _backend()
    if not _SESSION.get("id"):
        action_sync()
    exported = _client().rpc("export_tenet", session_id=_SESSION["id"])
    path = exported.get("path")
    if not path:
        import tempfile
        from pathlib import Path

        handle = tempfile.NamedTemporaryFile(prefix="emu-mcp-", suffix=".trace", delete=False)
        path = handle.name
        handle.close()
        Path(path).write_text(exported.get("trace") or "", encoding="utf-8")
    backend.message(f"[emu-mcp] Tenet trace ready: {path}\n")


def action_emulate_cursor() -> None:
    backend = _backend()
    if not _SESSION.get("id"):
        action_sync()
    emulate_range(backend, _client(), _SESSION["id"], backend.cursor(), None)


def action_writeback() -> None:
    backend = _backend()
    if not _SESSION.get("id"):
        action_sync()
    from emu_mcp_protocol import apply_writeback

    result = _client().writeback({"session_id": _SESSION["id"]})
    apply_writeback(backend, result)


class EmuMcpPlugin:
    def __init__(self) -> None:
        self.wanted_name = PLUGIN_NAME
        self.wanted_hotkey = PLUGIN_HOTKEY
        self.comment = "emu-mcp Unicorn emulation bridge"
        self.help = "Sync the IDB to emu-mcp, emulate, and write back decrypted strings"
        self.flags = 0

    def init(self) -> int:
        import ida_idaapi
        import ida_kernwin

        class _Handler(ida_kernwin.action_handler_t):
            def __init__(self, callback):
                super().__init__()
                self.callback = callback

            def activate(self, ctx):  # noqa: ANN001
                self.callback()
                return 1

            def update(self, ctx):  # noqa: ANN001
                return ida_kernwin.AST_ENABLE_ALWAYS

        actions = (
            ("emu_mcp:sync", "emu-mcp: Sync IDB to emulator", action_sync),
            ("emu_mcp:emu_func", "Emu-MCP: Emulate current function", action_emulate_function),
            ("emu_mcp:emu_here", "emu-mcp: Emulate from cursor", action_emulate_cursor),
            ("emu_mcp:tenet", "Emu-MCP: Export & load Tenet trace", action_export_tenet),
            ("emu_mcp:writeback", "emu-mcp: Write back strings/comments", action_writeback),
        )
        for action_id, label, callback in actions:
            desc = ida_kernwin.action_desc_t(action_id, label, _Handler(callback), "", label)
            ida_kernwin.register_action(desc)
            ida_kernwin.attach_action_to_menu("Edit/Plugins/", action_id, ida_kernwin.SETMENU_APP)
        ida_kernwin.msg("[emu-mcp] plugin loaded. Start emu-mcp, then use Edit > Plugins.\n")
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg: int) -> None:  # noqa: ARG002
        action_emulate_function()

    def term(self) -> None:
        return None


def PLUGIN_ENTRY() -> EmuMcpPlugin:  # noqa: N802
    return EmuMcpPlugin()


# Allow `ida_plugin/emu_mcp_ida.py` to be imported by tests without IDA.
if not _ida_available():
    PLUGIN_ENTRY  # keep symbol exported
