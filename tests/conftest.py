"""Shared pytest fixtures."""

from __future__ import annotations

import pytest

from emu_mcp.engine import Engine
from emu_mcp.manager import SessionManager


@pytest.fixture
def engine() -> Engine:
    return Engine(SessionManager())
