"""Fixtures for the config lesson: python/ on sys.path and secret values generated per run.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import logging
import secrets
import sys
from pathlib import Path

import pytest

LESSON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LESSON / "python"))


@pytest.fixture()
def fake():
    """Throwaway values with the right shape; generated here, never stored."""
    return {"db_password": "pw-" + secrets.token_urlsafe(18), "payments_api_key": "pk-" + secrets.token_hex(16)}


@pytest.fixture(autouse=True)
def plain_logging():
    """The app installs its redaction for the whole process: undo it after each test."""
    before = logging.getLogRecordFactory()
    yield
    logging.setLogRecordFactory(before)


@pytest.fixture(scope="session")
def lesson() -> Path:
    return LESSON

sys.path.insert(0, str(LESSON.parent / "_lib"))
