"""Fixtures for the dynamic-credentials lesson: python/ and the section's test library on sys.path.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

LESSON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LESSON / "python"))
sys.path.insert(0, str(LESSON.parent / "_lib"))


@pytest.fixture(scope="session")
def lesson() -> Path:
    return LESSON
