"""Transport startup behavior for both Python SDK call signatures."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emu_mcp.mcp_compat import run_mcp_server


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_run_type_error_is_not_retried(transport: str) -> None:
    failure = TypeError("failure inside the server")
    server = SimpleNamespace(run=Mock(side_effect=failure))

    with pytest.raises(TypeError) as exc:
        run_mcp_server(server, transport, "localhost", 1234)

    assert exc.value is failure
    if transport == "stdio":
        server.run.assert_called_once_with(transport="stdio")
    else:
        server.run.assert_called_once_with(transport="streamable-http", host="localhost", port=1234)


@pytest.mark.parametrize("transport", ["streamable_http", "sse"])
def test_legacy_server_reads_bind_address_from_settings(transport: str) -> None:
    settings = SimpleNamespace(host="localhost", port=8000)
    calls = []

    def run(*, transport: str) -> None:
        calls.append((transport, settings.host, settings.port))

    run_mcp_server(SimpleNamespace(run=run, settings=settings), transport, "127.0.0.1", 4321)
    assert calls == [(transport.replace("_", "-"), "127.0.0.1", 4321)]


def test_opaque_callable_receives_direct_bind_arguments() -> None:
    run = Mock()
    run.__signature__ = "unavailable"
    run_mcp_server(SimpleNamespace(run=run), "http", "localhost", 1234)
    run.assert_called_once_with(transport="streamable-http", host="localhost", port=1234)
