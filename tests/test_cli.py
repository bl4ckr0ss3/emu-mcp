"""CLI smoke tests."""

from __future__ import annotations

import subprocess
import sys


def test_cli_help() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "emu_mcp", "--help"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert "emu-mcp" in proc.stdout
    assert "--transport" in proc.stdout
    assert "stdio" in proc.stdout
    assert "streamable-http" in proc.stdout
    assert "sse" in proc.stdout
    assert "--ida-port" in proc.stdout


def test_cli_version() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "emu_mcp", "--version"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert "emu-mcp" in proc.stdout
