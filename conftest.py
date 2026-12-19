"""Root pytest configuration shared by every lesson.

Author: Animesh Kumar Dubey

* puts ``tools/`` on ``sys.path`` so tests can ``from testkit import ...``;
* puts each lesson's ``python/`` folder on ``sys.path`` (see ``tests/conftest.py`` in a lesson);
* marks every test by the folder it lives in: ``tests/unit`` -> ``unit``,
  ``tests/integration`` -> ``integration``, ``tests/regression`` -> ``regression``,
  so ``pytest -m unit`` runs only the fast, offline checks.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

LEVELS = ("unit", "integration", "regression")


def pytest_collection_modifyitems(config, items):
    for item in items:
        parts = Path(str(item.fspath)).parts
        for level in LEVELS:
            if level in parts:
                item.add_marker(getattr(pytest.mark, level))
