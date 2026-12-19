"""Fixtures for the dependency-scanning lesson: python/ on sys.path, the scan targets and recorded scans.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

LESSON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LESSON / "python"))
RECORDED = LESSON / "tests" / "regression" / "recorded"

# Advisories every scan of the old targets must report (stable: these will never be "un-published").
WATCHLIST = {
    "Maven/org.apache.logging.log4j:log4j-core": "CVE-2021-44228",  # Log4Shell
    "Maven/org.apache.commons:commons-text": "CVE-2022-42889",  # Text4Shell
    "PyPI/pyyaml": "CVE-2020-14343",
    "PyPI/requests": "CVE-2018-18074",
    "PyPI/jinja2": "CVE-2019-10906",
    "PyPI/urllib3": "CVE-2019-11324",
}


@pytest.fixture(scope="session")
def lesson() -> Path:
    return LESSON


@pytest.fixture(scope="session")
def recorded() -> dict:
    return {name: json.loads((RECORDED / f"{name}.json").read_text()) for name in ("osv-scanner", "pip-audit")}


@pytest.fixture(scope="session")
def watchlist() -> dict:
    return WATCHLIST
