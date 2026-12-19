"""Run the scanners on a target folder and return normalised findings.

Author: Animesh Kumar Dubey

OSV-Scanner runs with its offline databases (downloaded once, ~50 MB for PyPI and Maven) and without
transitive resolution, so a scan of the same files gives the same answer until the database changes.
pip-audit asks PyPI's JSON API, which serves the PyPA advisory database.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .normalise import Finding, from_osv, from_pip_audit


def osv_command(lockfiles: list[Path]) -> list[str]:
    cmd = ["osv-scanner", "scan", "source", "--format", "json", "--offline-vulnerabilities",
           "--download-offline-databases", "--no-resolve"]
    for f in lockfiles:
        cmd += ["--lockfile", str(f)]
    return cmd


def pip_audit_command(requirements: Path) -> list[str]:
    # --no-deps: the file is fully pinned; --disable-pip: do not create a venv or install anything
    return ["pip-audit", "--no-deps", "--disable-pip", "--requirement", str(requirements), "--format", "json",
            "--progress-spinner", "off"]


def run_json(cmd: list[str], env: dict | None = None) -> dict:
    import os

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env={**os.environ, **(env or {})})
    if proc.returncode not in (0, 1):  # 1 = vulnerabilities found
        raise RuntimeError(f"{cmd[0]} failed ({proc.returncode}): {proc.stderr[-2000:]}")
    return json.loads(proc.stdout)


def scan(targets: Path, db_dir: Path) -> tuple[list[Finding], dict, dict]:
    lockfiles = [targets / "python" / "requirements.txt", targets / "maven" / "pom.xml"]
    osv = run_json(osv_command(lockfiles), env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(db_dir)})
    pa = run_json(pip_audit_command(lockfiles[0]))
    return from_osv(osv) + from_pip_audit(pa), osv, pa
