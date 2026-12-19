"""Render local stdio client configurations using only the standard library."""

from __future__ import annotations

import argparse
import json
import sys


def _toml_literal(value: str | list[str]) -> str:
    # For strings and string arrays, JSON quoting works in TOML too. Escape
    # non-ASCII characters as scalar values, never JSON surrogate pairs.
    quoted = json.dumps(value, ensure_ascii=False)
    return "".join(c if ord(c) < 127 else f"\\U{ord(c):08X}" for c in quoted)


def render_config(args: argparse.Namespace) -> str:
    # Resolving a venv symlink could select the system interpreter instead.
    command = sys.executable
    argv = ["-m", "emu_mcp", "--transport", "stdio"]
    if args.ida_bridge:
        argv.extend(["--ida-bridge", "--ida-host", args.ida_host, "--ida-port", str(args.ida_port)])
    else:
        argv.append("--no-ida-bridge")
    if args.log_level != "INFO":
        argv.extend(["--log-level", args.log_level])

    if args.print_config == "toml":
        return (
            "[mcp_servers.emu-mcp]\n"
            f"command = {_toml_literal(command)}\n"
            f"args = {_toml_literal(argv)}"
        )
    return json.dumps({"mcpServers": {"emu-mcp": {"command": command, "args": argv}}}, indent=2)
