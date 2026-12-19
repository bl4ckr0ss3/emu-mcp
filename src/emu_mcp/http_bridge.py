"""HTTP JSON bridge used by the IDA Pro plugin."""

from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from emu_mcp.engine import Engine, get_engine
from emu_mcp.errors import EmuMcpError

LOG = logging.getLogger("emu_mcp.http_bridge")


class IdaBridge:
    def __init__(
        self,
        engine: Engine | None = None,
        host: str = "127.0.0.1",
        port: int = 8741,
    ) -> None:
        self.engine = engine or get_engine()
        self.host = host
        self.port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self, *, background: bool = True) -> None:
        handler = _make_handler(self.engine)
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self.port = int(self._httpd.server_address[1])
        if background:
            self._thread = threading.Thread(target=self._httpd.serve_forever, name="emu-mcp-ida-bridge", daemon=True)
            self._thread.start()
            LOG.info("IDA bridge listening on http://%s:%s", self.host, self.port)
        else:
            self._httpd.serve_forever()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"


def _make_handler(engine: Engine) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.debug("%s - " + fmt, self.address_string(), *args)

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            if not raw:
                return {}
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise EmuMcpError("JSON body must be an object", code="invalid_argument")
            return data

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            try:
                if path in {"/", "/health", "/v1/health"}:
                    self._send(200, {"ok": True, "service": "emu-mcp", "bridge": "ida"})
                    return
                if path == "/v1/sessions":
                    self._send(200, engine.list_sessions())
                    return
                self._send(404, {"ok": False, "error": f"Unknown path {path}"})
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            try:
                payload = self._read_json()
                if path in {"/v1/rpc", "/rpc"}:
                    method = payload.get("method")
                    params = payload.get("params") or {}
                    if not method:
                        raise EmuMcpError("RPC call requires method", code="invalid_argument")
                    self._send(200, engine.dispatch(str(method), params))
                    return
                if path in {"/v1/ida/sync", "/ida/sync"}:
                    self._send(200, engine.ida_sync(**payload))
                    return
                if path in {"/ida/sync_from_idb", "/v1/ida/sync_from_idb"}:
                    self._send(200, engine.dispatch("ida_sync_from_idb", payload))
                    return
                if path in {"/ida/emulate_cursor", "/v1/ida/emulate_cursor"}:
                    self._send(200, engine.dispatch("ida_emulate_cursor", payload))
                    return
                if path == "/v1/ida/emulate":
                    session_id = payload.get("session_id")
                    snap = engine.snapshot_create(session_id=session_id)
                    result = engine.emulate_until(
                        session_id=session_id,
                        start=payload.get("start"),
                        end=payload.get("end"),
                        max_instructions=payload.get("max_instructions", 1_000_000),
                        timeout_ms=payload.get("timeout_ms", 5_000),
                    )
                    writeback = engine.ida_writeback(session_id=session_id, snapshot_id=snap["snapshot_id"])
                    self._send(200, {"ok": True, "snapshot": snap, "emulation": result, "writeback": writeback})
                    return
                if path == "/v1/ida/writeback":
                    self._send(200, engine.ida_writeback(**payload))
                    return
                self._send(404, {"ok": False, "error": f"Unknown path {path}"})
            except EmuMcpError as exc:
                self._send(400, {"ok": False, "error": exc.message, "code": exc.code})
            except json.JSONDecodeError:
                self._send(400, {"ok": False, "error": "Invalid JSON"})
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})

    return Handler
