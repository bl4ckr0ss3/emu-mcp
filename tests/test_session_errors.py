"""User-visible errors for read-only calls against an empty session manager."""

import pytest

from emu_mcp.engine import Engine
from emu_mcp.errors import SessionNotFound


@pytest.mark.parametrize("params", [{}, {"session_id": ""}])
def test_empty_manager_explains_missing_session(engine: Engine, params: dict[str, str]) -> None:
    with pytest.raises(SessionNotFound, match="No active session") as error:
        engine.dispatch("get_session_info", params)
    assert error.value.code == "session_not_found"
    assert engine.dispatch("list_sessions") == {"ok": True, "sessions": []}


def test_unknown_session_preserves_requested_id(engine: Engine) -> None:
    with pytest.raises(SessionNotFound) as error:
        engine.dispatch("get_session_info", {"session_id": "emu-42"})
    assert str(error.value) == "Unknown session: emu-42"
    assert error.value.code == "session_not_found"
