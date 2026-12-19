"""Fixtures for the signing lesson: python/ on sys.path.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

LESSON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LESSON / "python"))


@pytest.fixture(scope="session")
def lesson() -> Path:
    return LESSON
