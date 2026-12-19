"""Offline installation checks that work even when runtime dependencies are missing."""

from __future__ import annotations

import json
import platform
import sys
from contextlib import redirect_stdout
from importlib import import_module, metadata

from emu_mcp import __version__


def _check_dependency(name: str) -> dict[str, str | None]:
    try:
        version = metadata.version(name)
    except metadata.PackageNotFoundError:
        return {"version": None, "error": f"{name} is not installed"}
    try:
        # Native libraries can fail to load even when package metadata is present.
        import_module("mcp.server" if name == "mcp" else name)
    except Exception as exc:
        # A broken package should not prevent checks of the other dependencies.
        return {"version": version, "error": f"{type(exc).__name__}: {exc}"}
    return {"version": version, "error": None}


def run_doctor(output: str) -> int:
    # Keep import-time messages out of machine-readable output.
    with redirect_stdout(sys.stderr):
        checks = {name: _check_dependency(name) for name in ("unicorn", "capstone", "lief", "mcp")}
    ok = all(check["error"] is None for check in checks.values())
    python = platform.python_version()
    if output == "json":
        print(json.dumps({"ok": ok, "version": __version__, "python": python, "dependencies": checks}))
    else:
        print(f"emu-mcp {__version__}  Python {python}")
        for name, check in checks.items():
            label = f"{name} {check['version']}" if check["version"] else name
            print(f"[FAIL] {label}: {check['error']}" if check["error"] else f"[OK] {label}")
    return 0 if ok else 1
