"""A plugin updater that checks a SHA-256 from the same server it downloads the plugin from.

Author: Animesh Kumar Dubey

Deliberately vulnerable. A checksum proves the bytes were not corrupted in transit; it says
nothing about who made them. Whoever can change the artifact on the mirror (or in a cache, or on
the CDN) changes the manifest next to it, and the check passes. There is also no version check,
so an attacker can serve last year's plugin with a known hole (a rollback).
"""

from __future__ import annotations

import hashlib
from pathlib import Path


class UpdateRejected(Exception):
    pass


def apply_update(manifest: dict, artifact: bytes, install_dir: Path, installed_version: int) -> Path:
    # installed_version is accepted and never compared: a rollback installs fine
    if hashlib.sha256(artifact).hexdigest() != manifest["sha256"]:
        raise UpdateRejected("checksum mismatch")  # catches a truncated download, nothing else
    target = install_dir / f"plugin-{manifest['version']}.py"
    target.write_bytes(artifact)
    return target
