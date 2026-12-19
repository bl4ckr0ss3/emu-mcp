"""IDA bridge protocol helpers. No IDA imports; safe to unit-test."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Protocol


DEFAULT_BRIDGE = "http://127.0.0.1:8741"


class IdaBackend(Protocol):
    def imagebase(self) -> int: ...
    def cursor(self) -> int: ...
    def architecture(self) -> str: ...
    def function_bounds(self, ea: int) -> tuple[int, int] | None: ...
    def segments(self) -> list[dict[str, Any]]: ...
    def get_bytes(self, ea: int, size: int) -> bytes: ...
    def set_comment(self, ea: int, text: str, repeatable: bool = True) -> None: ...
    def set_name(self, ea: int, name: str) -> None: ...
    def message(self, text: str) -> None: ...
    def input_path(self) -> str: ...


def normalize_arch(procname: str, bits: int) -> str:
    name = (procname or "").lower()
    if "mips" in name:
        return "mips"
    if name in {"arm", "armb"} or name.startswith("arm"):
        return "arm64" if bits == 64 or "64" in name or "aarch64" in name else "arm"
    if "aarch64" in name:
        return "arm64"
    if bits == 64 or name in {"metapc", "x86_64", "amd64"} and bits == 64:
        return "x64" if bits == 64 else "x86"
    if bits == 64:
        return "x64"
    return "x86"


def collect_segments(backend: IdaBackend, *, max_seg_size: int = 8 * 1024 * 1024) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    for segment in backend.segments():
        start = int(segment["start"])
        end = int(segment["end"])
        size = max(0, end - start)
        if size == 0:
            continue
        read_size = min(size, max_seg_size)
        data = backend.get_bytes(start, read_size) or b""
        collected.append(
            {
                "name": segment.get("name") or "seg",
                "start": hex(start),
                "end": hex(end),
                "size": size,
                "perm": segment.get("perm") or "rwx",
                "bytes_hex": data.hex(),
            }
        )
    return collected


def _ea(value: Any) -> int:
    if isinstance(value, str):
        return int(value, 16) if value.lower().startswith("0x") else int(value, 0)
    return int(value)


def build_sync_payload(backend: IdaBackend) -> dict[str, Any]:
    cursor = backend.cursor()
    bounds = backend.function_bounds(cursor)
    entry = bounds[0] if bounds else cursor
    payload = {
        "arch": backend.architecture(),
        "image_base": hex(backend.imagebase()),
        "cursor": hex(cursor),
        "entry": hex(entry),
        "segments": collect_segments(backend),
    }
    if bounds:
        payload["start_ea"] = hex(bounds[0])
        payload["end_ea"] = hex(bounds[1])
    path_fn = getattr(backend, "input_path", None)
    if callable(path_fn):
        path = path_fn()
        if path:
            payload["path"] = path
            payload["binary_path"] = path
    return payload


def build_sync_from_idb_payload(
    backend: IdaBackend,
    *,
    registers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload = build_sync_payload(backend)
    if registers:
        payload["registers"] = registers
    return payload


def build_emulate_cursor_payload(
    backend: IdaBackend,
    session_id: str,
    *,
    max_instructions: int = 1_000_000,
) -> dict[str, Any]:
    cursor = backend.cursor()
    bounds = backend.function_bounds(cursor)
    start, end = bounds if bounds else (cursor, None)
    payload: dict[str, Any] = {
        "session_id": session_id,
        "cursor": hex(cursor),
        "start": hex(start),
        "start_ea": hex(start),
        "max_instructions": max_instructions,
    }
    if end is not None:
        payload["end"] = hex(end)
        payload["end_ea"] = hex(end)
    return payload


def annotation_payload(result: dict[str, Any]) -> dict[str, Any]:
    comments = []
    for item in result.get("comments") or []:
        ea = item.get("ea", item.get("address"))
        text = item.get("text", item.get("comment") or "")
        comments.append({"ea": ea, "text": text, "repeatable": bool(item.get("repeatable", True))})
    names = []
    for item in result.get("names") or []:
        names.append({"ea": item.get("ea", item.get("address")), "name": item.get("name")})
    return {
        "comments": comments,
        "names": names,
        "decrypted_strings": result.get("decrypted_strings") or result.get("strings") or [],
        "tenet_trace_path": result.get("tenet_trace_path"),
    }


def apply_writeback(backend: IdaBackend, writeback: dict[str, Any]) -> dict[str, int]:
    comments = 0
    names = 0
    for item in writeback.get("comments") or []:
        raw_ea = item.get("ea", item.get("address"))
        ea = _ea(raw_ea)
        text = str(item.get("text") or item.get("comment") or "")
        backend.set_comment(ea, text, bool(item.get("repeatable", True)))
        comments += 1
    for item in writeback.get("names") or []:
        raw_ea = item.get("ea", item.get("address"))
        ea = _ea(raw_ea)
        backend.set_name(ea, str(item.get("name") or ""))
        names += 1
    strings = writeback.get("strings") or writeback.get("decrypted_strings") or []
    return {"comments": comments, "names": names, "strings": len(strings)}


class BridgeClient:
    def __init__(self, base_url: str = DEFAULT_BRIDGE, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = self.base_url + path
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Bridge HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Unable to reach emu-mcp IDA bridge at {url}: {exc}") from exc
        parsed = json.loads(body) if body else {}
        if isinstance(parsed, dict) and parsed.get("ok") is False:
            raise RuntimeError(parsed.get("error") or "Bridge request failed")
        return parsed

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def rpc(self, method: str, **params: Any) -> dict[str, Any]:
        return self._request("POST", "/v1/rpc", {"method": method, "params": params})

    def sync(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/ida/sync", payload)

    def sync_from_idb(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/ida/sync_from_idb", payload)

    def emulate(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/ida/emulate", payload)

    def emulate_cursor(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/ida/emulate_cursor", payload)

    def writeback(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request("POST", "/v1/ida/writeback", payload or {})


def sync_idb(backend: IdaBackend, client: BridgeClient) -> dict[str, Any]:
    payload = build_sync_from_idb_payload(backend)
    try:
        result = client.sync_from_idb(payload)
    except RuntimeError:
        result = client.sync(payload)
    backend.message(f"[emu-mcp] synced session {result.get('session_id')} ({len(payload['segments'])} segments)\n")
    return result


def emulate_cursor(
    backend: IdaBackend,
    client: BridgeClient,
    session_id: str,
    *,
    max_instructions: int = 1_000_000,
) -> dict[str, Any]:
    payload = build_emulate_cursor_payload(backend, session_id, max_instructions=max_instructions)
    result = client.emulate_cursor(payload)
    annotations = annotation_payload(result)
    applied = apply_writeback(backend, annotations)
    backend.message(
        "[emu-mcp] emulate_cursor "
        f"stop={result.get('emulation', {}).get('stop_reason')} "
        f"strings={applied['strings']} comments={applied['comments']} "
        f"tenet={annotations.get('tenet_trace_path')}\n"
    )
    result["annotations"] = annotations
    return result


def emulate_range(
    backend: IdaBackend,
    client: BridgeClient,
    session_id: str,
    start: int,
    end: int | None = None,
    max_instructions: int = 1_000_000,
) -> dict[str, Any]:
    payload = {
        "session_id": session_id,
        "start": hex(start),
        "max_instructions": max_instructions,
    }
    if end is not None:
        payload["end"] = hex(end)
    result = client.emulate(payload)
    writeback = result.get("writeback") or {}
    applied = apply_writeback(backend, writeback)
    backend.message(
        f"[emu-mcp] emulate stop={result.get('emulation', {}).get('stop_reason')} "
        f"strings={applied['strings']} comments={applied['comments']}\n"
    )
    return result
