"""Fixtures for the External Secrets lesson: python/ on sys.path and a fake kubelet secret volume.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

LESSON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LESSON / "python"))


def write_version(folder: Path, values: dict[str, str], stamp: str) -> None:
    """What the kubelet's AtomicWriter does: a new timestamped folder, then one atomic symlink rename."""
    folder.mkdir(parents=True, exist_ok=True)
    real = folder / f"..{stamp}"
    real.mkdir()
    for k, v in values.items():
        (real / k).write_text(v)
    tmp = folder / "..data_tmp"
    tmp.symlink_to(real.name)
    old = os.readlink(folder / "..data") if (folder / "..data").is_symlink() else None
    os.replace(tmp, folder / "..data")
    for k in values:
        if not (folder / k).is_symlink():
            (folder / k).symlink_to(f"..data/{k}")
    if old:
        for f in (folder / old).iterdir():
            f.unlink()
        (folder / old).rmdir()


@pytest.fixture(scope="session")
def lesson() -> Path:
    return LESSON


@pytest.fixture(scope="session")
def kubelet_writer():
    return write_version
