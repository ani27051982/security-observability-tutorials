"""Puts the vulnerable and the fixed Python apps of the A07 lesson on sys.path.

Author: Animesh Kumar Dubey
"""

import sys
from pathlib import Path

LESSON = Path(__file__).resolve().parent.parent
for side in ("vulnerable", "fixed"):
    path = str(LESSON / side / "python")
    if path not in sys.path:
        sys.path.insert(0, path)
