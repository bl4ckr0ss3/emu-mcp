"""CLI smoke tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from emu_mcp import __version__, doctor


def _without_dependencies(*args: str) -> subprocess.CompletedProcess[str]:
    # Use only the standard library and the source tree, even in an editable install.
    return subprocess.run(
        [sys.executable, "-E", "-S", "-m", "emu_mcp", *args],
        cwd=Path(__file__).resolve().parents[1] / "src",
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_cli_help() -> None:
    proc = _without_dependencies("--help")
    assert proc.returncode == 0
    assert "emu-mcp" in proc.stdout
    assert "--doctor" in proc.stdout
    assert "--transport" in proc.stdout
    assert "stdio" in proc.stdout
    assert "streamable-http" in proc.stdout
    assert "sse" in proc.stdout
    assert "--ida-port" in proc.stdout


def test_cli_version() -> None:
    proc = _without_dependencies("--version")
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"emu-mcp {__version__}"


def test_doctor_reports_missing_dependencies() -> None:
    proc = _without_dependencies("--doctor", "json")
    assert proc.returncode == 1
    report = json.loads(proc.stdout)
    assert report["ok"] is False
    assert set(report["dependencies"]) == {"unicorn", "capstone", "lief", "mcp"}
    for name, check in report["dependencies"].items():
        assert check["version"] is None
        assert name in check["error"]


def test_startup_suggests_doctor_without_polluting_stdio() -> None:
    proc = _without_dependencies("--no-ida-bridge")
    assert proc.returncode == 1
    assert proc.stdout == ""
    assert "--doctor" in proc.stderr


def test_doctor_with_installed_dependencies() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "emu_mcp", "--doctor"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    for name in ("unicorn", "capstone", "lief", "mcp"):
        assert f"[OK] {name} " in proc.stdout


def test_doctor_continues_after_dll_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def load(module: str) -> None:
        if module == "unicorn":
            raise OSError("DLL load failed")
        print(f"loading {module}")

    monkeypatch.setattr(doctor, "import_module", load)
    assert doctor.run_doctor("json") == 1
    captured = capsys.readouterr()
    checks = json.loads(captured.out)["dependencies"]
    assert checks["unicorn"]["version"]
    assert "DLL load failed" in checks["unicorn"]["error"]
    assert checks["mcp"]["error"] is None
    assert "loading mcp.server" in captured.err


def test_public_classes_are_still_importable() -> None:
    import emu_mcp
    from emu_mcp.engine import Engine
    from emu_mcp.manager import SessionManager

    assert emu_mcp.Engine is Engine
    assert emu_mcp.SessionManager is SessionManager
    with pytest.raises(AttributeError):
        getattr(emu_mcp, "unknown_attribute")
