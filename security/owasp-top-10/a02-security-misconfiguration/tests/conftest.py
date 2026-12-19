"""Puts the vulnerable and fixed Python apps (and the shared attack script) on sys.path.

Author: Animesh Kumar Dubey
"""

import sys
from pathlib import Path

LESSON = Path(__file__).resolve().parent.parent
for p in (LESSON / "vulnerable" / "python", LESSON / "fixed" / "python", LESSON / "tests"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
