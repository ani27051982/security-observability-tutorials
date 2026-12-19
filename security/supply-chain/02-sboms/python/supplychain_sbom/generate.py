"""The commands that produce each SBOM, kept in one place so tests and the Makefile run the same thing.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

QUIET = {"SYFT_CHECK_FOR_APP_UPDATE": "false"}  # no update check: the scan stays offline


def syft_command(target: str) -> list[str]:
    """``dir:<folder>``, ``file:<jar>`` or ``docker:<image>`` -> CycloneDX JSON on stdout."""
    return ["syft", "scan", target, "-o", "cyclonedx-json", "-q"]


def cyclonedx_py_command(requirements: Path) -> list[str]:
    return ["cyclonedx-py", "requirements", str(requirements), "--of", "JSON", "--sv", "1.6",
            "--output-reproducible", "-o", "-"]


def run(cmd: list[str]) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env={**os.environ, **QUIET})
    if proc.returncode != 0:
        raise RuntimeError(f"{cmd[0]} failed ({proc.returncode}): {proc.stderr[-2000:]}")
    return json.loads(proc.stdout)
