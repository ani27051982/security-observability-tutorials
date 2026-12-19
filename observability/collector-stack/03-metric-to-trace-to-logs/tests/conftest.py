"""Puts this lesson's python/ and the section's test helpers (_lib/) on sys.path.

Author: Animesh Kumar Dubey
"""
import sys
from pathlib import Path

LESSON = Path(__file__).resolve().parents[1]
for p in (LESSON / "python", LESSON.parent / "_lib"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
