"""Offline test doubles for optional stdio diagnostics."""

import asyncio
import json
from unittest.mock import AsyncMock, Mock

import pytest

from emu_mcp import doctor


def test_default_doctor_does_not_start_a_process(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = Mock()
    monkeypatch.setattr(doctor, "_check_stdio", probe)
    assert doctor.run_doctor("json") == 0
    probe.assert_not_called()


def test_stdio_error_keeps_json_parseable(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    async def fail() -> None:
        print("unexpected dependency noise")
        raise OSError("server did not start")

    monkeypatch.setattr(doctor, "_ping_stdio", fail)
    assert doctor.run_doctor("json", check_stdio=True) == 1
    capture = capsys.readouterr()
    assert "unexpected dependency noise" in capture.err
    report = json.loads(capture.out)
    assert report["ok"] is False
    assert report["stdio"]["error"] == "OSError: server did not start"


def test_stdio_timeout_is_reported(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(doctor, "_ping_stdio", AsyncMock(side_effect=asyncio.TimeoutError()))
    assert doctor.run_doctor("text", check_stdio=True) == 1
    assert "timed out" in capsys.readouterr().out
