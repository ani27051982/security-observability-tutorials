"""Puts this lesson's python/ folder on sys.path. Author: Animesh Kumar Dubey"""

import sys
from pathlib import Path

LESSON = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LESSON / "python"))
