"""Run gitleaks and turn its JSON report into findings that never hold the secret itself.

Author: Animesh Kumar Dubey

gitleaks reports the raw secret in ``Secret`` and ``Match`` unless ``--redact`` is given. We need
*some* identity for a secret (to tell "the same key, still in HEAD" from "a key only in history"),
so the report is written to a private temporary folder, each secret is replaced by the first 16
hex digits of its SHA-256, and the file is deleted before this module returns.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

MODES = ("git", "dir")


@dataclass(frozen=True)
class Finding:
    rule: str
    file: str
    line: int
    commit: str  # "" for a `dir` scan
    fingerprint: str
    secret_sha256: str = field(repr=False)


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    exit_code: int


def secret_id(secret: str) -> str:
    """A stable, non-reversible handle for a secret (16 hex digits of SHA-256)."""
    return hashlib.sha256(secret.encode()).hexdigest()[:16]


def parse_report(raw: str | list, root: str | Path | None = None) -> list[Finding]:
    """Findings from gitleaks' JSON report, sorted, with every secret replaced by its hash.

    A ``dir`` scan reports paths as given on the command line; ``root`` makes them relative, so a
    history finding and a HEAD finding for the same file compare equal.
    """
    items = json.loads(raw) if isinstance(raw, str) else raw
    prefix = str(root).rstrip("/") + "/" if root else ""
    found = [Finding(rule=i["RuleID"], file=i["File"].removeprefix(prefix), line=int(i["StartLine"]), commit=i.get("Commit", ""),
                     fingerprint=i["Fingerprint"], secret_sha256=secret_id(i["Secret"])) for i in items]
    return sorted(found, key=lambda f: (f.file, f.line, f.rule, f.commit))


def build_command(mode: str, source: str | Path, report: str | Path, config: str | Path | None = None,
                  baseline: str | Path | None = None, binary: str = "gitleaks") -> list[str]:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, not {mode!r}")
    cmd = [binary, mode, str(source), "--report-format", "json", "--report-path", str(report),
           "--no-banner", "--log-level", "error", "--exit-code", "1"]
    if config:
        cmd += ["--config", str(config)]
    if baseline:
        cmd += ["--baseline-path", str(baseline)]
    return cmd


def scan(source: str | Path, mode: str = "git", config: str | Path | None = None,
         baseline: str | Path | None = None, binary: str = "gitleaks") -> ScanResult:
    """Scan a repository's history (``git``) or a folder as it is now (``dir``)."""
    with tempfile.TemporaryDirectory(prefix="leakscan-") as tmp:
        os.chmod(tmp, 0o700)
        report = Path(tmp) / "report.json"
        proc = subprocess.run(build_command(mode, source, report, config, baseline, binary),
                              capture_output=True, text=True, timeout=300)
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"gitleaks failed ({proc.returncode}): {proc.stderr.strip()}")
        raw = report.read_text(encoding="utf-8") if report.exists() else "[]"
        findings = parse_report(raw, root=source if mode == "dir" else None)
    return ScanResult(findings, proc.returncode)


def commit_order(repo: str | Path) -> list[str]:
    """Commits of HEAD, oldest first, so a finding's commit can be shown as #1, #2, ..."""
    out = subprocess.run(["git", "-C", str(repo), "rev-list", "--reverse", "HEAD"], capture_output=True,
                         text=True, check=True).stdout
    return out.split()
