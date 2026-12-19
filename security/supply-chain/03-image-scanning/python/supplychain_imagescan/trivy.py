"""Run Trivy on an image archive and read its JSON report.

Author: Animesh Kumar Dubey

The image is scanned from ``docker save`` output (``--input``), so Trivy needs no access to the Docker
daemon, and the vulnerability database lives in a cache folder you choose (CI caches it between runs).
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True, order=True)
class Finding:
    id: str
    package: str
    installed: str
    fixed: str
    severity: str


def command(image_tar: Path, cache: Path, ignorefile: Path | None = None, severity: str | None = None,
            exit_code: int = 0) -> list[str]:
    cmd = ["trivy", "image", "--input", str(image_tar), "--cache-dir", str(cache), "--scanners", "vuln",
           "--format", "json", "--quiet", "--exit-code", str(exit_code)]
    if ignorefile:
        cmd += ["--ignorefile", str(ignorefile)]
    if severity:
        cmd += ["--severity", severity]
    return cmd


def run(cmd: list[str]) -> tuple[dict, int]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"trivy failed ({proc.returncode}): {proc.stderr[-2000:]}")
    return json.loads(proc.stdout), proc.returncode


def findings(report: dict) -> list[Finding]:
    out = []
    for result in report.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            out.append(Finding(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"], v.get("FixedVersion", ""),
                               v["Severity"]))
    return sorted(out)


def counts(found: list[Finding]) -> dict[str, int]:
    return {s: sum(f.severity == s for f in found) for s in SEVERITIES if any(f.severity == s for f in found)}
