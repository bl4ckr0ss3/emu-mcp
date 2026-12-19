"""Generated configurations must round-trip through real client file formats."""

from __future__ import annotations

import json
import sys

import pytest

from emu_mcp import cli

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


@pytest.mark.parametrize("executable", [r"C:\Program Files\Çağrı 🚀\python.exe", '/tmp/a"b/venv/bin/python'])
def test_client_formats_preserve_interpreter_and_args(
    executable: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "executable", executable)
    options = ["--ida-bridge", "--ida-host", "localhost", "--ida-port", "9020", "--log-level", "DEBUG"]
    assert cli.main(["--print-config", "json", *options]) == 0
    entry = json.loads(capsys.readouterr().out)["mcpServers"]["emu-mcp"]
    assert cli.main(["--print-config", "toml", *options]) == 0
    codex = tomllib.loads(capsys.readouterr().out)["mcp_servers"]["emu-mcp"]
    assert entry == codex == {
        "command": executable,
        "args": ["-m", "emu_mcp", "--transport", "stdio", *options],
    }


@pytest.mark.parametrize(
    "options",
    [
        ["--doctor"],
        ["--transport", "streamable-http"],
        ["--port", "9020"],
        ["--host", "localhost"],
        ["--ida-port", "9020"],
        ["--no-ida-bridge", "--ida-host", "localhost"],
    ],
)
def test_incompatible_config_options(options: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--print-config", *options])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--print-config" in captured.err or "--ida-bridge" in captured.err
