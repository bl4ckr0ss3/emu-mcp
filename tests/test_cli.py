"""CLI smoke tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from emu_mcp import __version__, cli, doctor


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


def test_stdio_exits_cleanly_on_eof() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "emu_mcp", "--no-ida-bridge"],
        input="",
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""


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
    def load(module: str) -> Mock:
        if module == "unicorn":
            raise OSError("DLL load failed")
        print(f"loading {module}")
        return Mock(spec=["MCPServer"])

    monkeypatch.setattr(doctor, "import_module", load)
    assert doctor.run_doctor("json") == 1
    captured = capsys.readouterr()
    checks = json.loads(captured.out)["dependencies"]
    assert checks["unicorn"]["version"]
    assert "DLL load failed" in checks["unicorn"]["error"]
    assert checks["mcp"]["error"] is None
    assert "loading mcp.server" in captured.err


def test_doctor_handles_unreadable_metadata(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def version(name: str) -> str:
        if name == "capstone":
            raise OSError("cannot read METADATA")
        return "1.0"

    monkeypatch.setattr(doctor.metadata, "version", version)
    monkeypatch.setattr(doctor, "import_module", Mock())
    assert doctor.run_doctor("json") == 1
    checks = json.loads(capsys.readouterr().out)["dependencies"]
    assert "cannot read METADATA" in checks["capstone"]["error"]
    assert checks["lief"]["error"] is None


@pytest.mark.parametrize("has_fastmcp", [True, False])
def test_doctor_checks_sdk_fallback(monkeypatch: pytest.MonkeyPatch, has_fastmcp: bool) -> None:
    fallback = Mock(spec=["FastMCP"] if has_fastmcp else [])
    load = Mock(side_effect=[Mock(spec=[]), fallback])
    monkeypatch.setattr(doctor, "import_module", load)
    result = doctor._check_dependency("mcp")
    assert (result["error"] is None) == has_fastmcp
    assert load.call_args_list == [call("mcp.server"), call("mcp.server.fastmcp")]


def test_public_classes_are_still_importable() -> None:
    import emu_mcp
    from emu_mcp.engine import Engine
    from emu_mcp.manager import SessionManager

    assert emu_mcp.Engine is Engine
    assert emu_mcp.SessionManager is SessionManager
    with pytest.raises(AttributeError):
        getattr(emu_mcp, "unknown_attribute")


@pytest.fixture
def runtime(monkeypatch: pytest.MonkeyPatch) -> Mock:
    runtime = Mock()
    monkeypatch.setattr("emu_mcp.engine.get_engine", lambda: runtime.engine)
    monkeypatch.setattr("emu_mcp.http_bridge.IdaBridge", runtime.bridge_factory)
    monkeypatch.setattr("emu_mcp.mcp_server.build_mcp_server", runtime.build)
    monkeypatch.setattr("emu_mcp.mcp_compat.run_mcp_server", runtime.run)
    return runtime


def test_missing_sdk_does_not_start_bridge(runtime: Mock, capsys: pytest.CaptureFixture[str]) -> None:
    runtime.build.side_effect = ModuleNotFoundError("No module named 'mcp'")
    assert cli.main([]) == 1
    runtime.bridge_factory.assert_not_called()
    runtime.engine.manager.close_all.assert_called_once_with()
    assert "--doctor" in capsys.readouterr().err


def test_bridge_bind_failure_closes_sessions(runtime: Mock) -> None:
    runtime.bridge_factory.return_value.start.side_effect = OSError("address already in use")
    assert cli.main([]) == 1
    runtime.run.assert_not_called()
    runtime.engine.manager.close_all.assert_called_once_with()


def test_interrupt_stops_bridge_before_closing_sessions(runtime: Mock) -> None:
    runtime.run.side_effect = KeyboardInterrupt
    assert cli.main([]) == 0
    assert runtime.mock_calls[-2:] == [call.bridge_factory().stop(), call.engine.manager.close_all()]


def test_bridge_shutdown_error_still_closes_sessions(runtime: Mock) -> None:
    runtime.bridge_factory.return_value.stop.side_effect = RuntimeError("shutdown failed")
    with pytest.raises(RuntimeError, match="shutdown failed"):
        cli.main([])
    runtime.engine.manager.close_all.assert_called_once_with()
