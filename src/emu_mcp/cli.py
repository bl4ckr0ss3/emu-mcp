"""Command-line entry point for emu-mcp."""

from __future__ import annotations

import argparse
import logging
import sys
from contextlib import ExitStack

from emu_mcp import __version__


def _port(value: str) -> int:
    message = "expected an integer from 0 to 65535 (0 requests an available port)"
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(message) from None
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError(message)
    return port


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="emu-mcp",
        description=(
            "Unicorn Engine emulation and tracing MCP server with an IDA Pro HTTP bridge. "
            "Designed for AI-assisted reverse engineering and malware analysis."
        ),
    )
    parser.add_argument("--version", action="version", version=f"emu-mcp {__version__}")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--doctor",
        nargs="?",
        const="text",
        choices=("text", "json"),
        help="Check runtime imports and exit (default output: text)",
    )
    parser.add_argument(
        "--check-stdio",
        action="store_true",
        help="With --doctor, start a temporary local server without the IDA bridge and ping it",
    )
    actions.add_argument(
        "--print-config",
        nargs="?",
        const="json",
        choices=("json", "toml"),
        help="Print a local stdio client configuration and exit (default: JSON, bridge off)",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "http", "sse"),
        default="stdio",
        help="MCP transport (default: stdio). 'http' is an alias for streamable-http.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for HTTP/SSE MCP transports")
    parser.add_argument("--port", type=_port, default=8000, help="MCP HTTP/SSE port (default: 8000)")
    parser.add_argument(
        "--ida-bridge",
        dest="ida_bridge",
        action="store_true",
        default=None,
        help="Enable the IDA Pro HTTP bridge (on for direct launches, opt-in for --print-config)",
    )
    parser.add_argument(
        "--no-ida-bridge",
        dest="ida_bridge",
        action="store_false",
        help="Disable the IDA Pro HTTP bridge",
    )
    parser.add_argument("--ida-host", default="127.0.0.1", help="Bind host for the IDA HTTP bridge")
    parser.add_argument("--ida-port", type=_port, default=8741, help="IDA HTTP bridge port (default: 8741)")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Log level written to stderr",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check_stdio and not args.doctor:
        parser.error("--check-stdio requires --doctor")
    if args.doctor:
        from emu_mcp.doctor import run_doctor

        return run_doctor(args.doctor, check_stdio=args.check_stdio)

    if args.ida_bridge is None:
        args.ida_bridge = args.print_config is None
    if args.print_config:
        from emu_mcp.client_config import render_config

        if args.transport != "stdio" or any(
            getattr(args, key) != parser.get_default(key) for key in ("host", "port")
        ):
            parser.error("--print-config supports local stdio only. Omit --host and --port.")
        if not args.ida_bridge and any(
            getattr(args, key) != parser.get_default(key) for key in ("ida_host", "ida_port")
        ):
            parser.error("Use --ida-bridge with --ida-host or --ida-port when printing a configuration.")
        print(render_config(args))
        return 0

    if (
        args.transport != "stdio"
        and args.ida_bridge
        and args.port != 0
        and args.port == args.ida_port
        and args.host.casefold() == args.ida_host.casefold()
    ):
        parser.error(
            f"MCP and the IDA bridge both use {args.host}:{args.port}. "
            "Choose a different --port or --ida-port, or use --no-ida-bridge."
        )

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    with ExitStack() as cleanup:
        try:
            from emu_mcp.engine import get_engine
            from emu_mcp.http_bridge import IdaBridge
            from emu_mcp.mcp_compat import run_mcp_server
            from emu_mcp.mcp_server import build_mcp_server

            engine = get_engine()
            cleanup.callback(engine.manager.close_all)
            server = build_mcp_server(engine)
        except (ImportError, OSError) as exc:
            print(f"emu-mcp: {exc}. Run 'emu-mcp --doctor' to check the installation.", file=sys.stderr)
            return 1

        if args.ida_bridge:
            bridge = IdaBridge(engine=engine, host=args.ida_host, port=args.ida_port)
            try:
                bridge.start(background=True)
            except OSError as exc:
                logging.getLogger("emu_mcp").error("Failed to start IDA bridge: %s", exc)
                return 1
            cleanup.callback(bridge.stop)
            logging.getLogger("emu_mcp").info("IDA bridge: %s", bridge.url)

        try:
            run_mcp_server(server, args.transport, args.host, args.port)
        except KeyboardInterrupt:
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
