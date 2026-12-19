"""Lets the regression tests reuse the unit tests' fake clock.

Author: Animesh Kumar Dubey
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
