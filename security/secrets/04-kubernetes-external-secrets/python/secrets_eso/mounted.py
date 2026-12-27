"""Read a Kubernetes Secret mounted as files, and notice when the kubelet swaps in a new version.

Author: Animesh Kumar Dubey

The kubelet writes a secret volume atomically (``AtomicWriter``)::

    /etc/orders/..2026_12_19_10_00_00.123456789/db_password   the real files, one folder per version
    /etc/orders/..data -> ..2026_12_19_10_00_00.123456789      one symlink, renamed into place
    /etc/orders/db_password -> ..data/db_password              stable names for the app

So the version is the target of ``..data``: compare it, and reload every key at once when it moves.
Reading files key by key without that check can mix an old password with a new user name. (A
``subPath`` mount is a copy and never updates; environment variables never update either.)
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path


class MountedSecret:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.version: str | None = None
        self._values: dict[str, str] = {}
        self.reloads = 0
        self.refresh()

    def current_version(self) -> str:
        data = self.folder / "..data"
        return os.readlink(data) if data.is_symlink() else "plain-files"

    def refresh(self) -> bool:
        """Reload all keys if the version changed; True when it did."""
        version = self.current_version()
        if version == self.version:
            return False
        base = self.folder / "..data" if version != "plain-files" else self.folder
        values = {p.name: p.read_text(encoding="utf-8") for p in sorted(base.iterdir())
                  if p.is_file() and not p.name.startswith(".")}
        if self.current_version() != version:  # swapped while we read: try again next time
            return False
        self.version, self._values = version, values
        self.reloads += 1
        return True

    def snapshot(self) -> dict[str, str]:
        """Every key of one version. Take values that belong together from one snapshot, not from two get() calls."""
        return dict(self._values)  # refresh replaces the dict, it never changes it

    def get(self, key: str) -> str:
        return self._values[key]

    def fingerprint(self, key: str) -> str:
        """Safe to log or expose: tells versions apart without revealing the value."""
        return hashlib.sha256(self._values[key].encode()).hexdigest()[:12]

    def keys(self) -> list[str]:
        return sorted(self._values)
