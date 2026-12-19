"""Decide what each leaked secret needs: rotate it, and whether it is still in the code.

Author: Animesh Kumar Dubey

A history scan finds every secret ever committed; a scan of the working tree finds the ones still
there. A secret that was "removed" in a later commit is still in every clone, fork and CI cache,
so it is exactly as leaked as one that is still in HEAD: both must be rotated. Only the
clean-up differs.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .gitleaks import Finding


@dataclass(frozen=True)
class Exposure:
    secret: str  # secret_sha256 of the finding
    rule: str
    files: tuple[str, ...]
    commits: tuple[str, ...]
    live: bool

    @property
    def action(self) -> str:
        if self.live:
            return "rotate now, then move it to the secret store and delete it from the code"
        return "rotate now; it is still in history, so rewriting history alone does not help"


def triage(history: list[Finding], head: list[Finding]) -> list[Exposure]:
    """Group history findings by secret and mark the ones the HEAD scan still sees."""
    live = {f.secret_sha256 for f in head}
    grouped: dict[str, list[Finding]] = {}
    for f in history:
        grouped.setdefault(f.secret_sha256, []).append(f)
    out = [Exposure(secret=s, rule=fs[0].rule, files=tuple(sorted({f.file for f in fs})),
                    commits=tuple(sorted({f.commit for f in fs})), live=s in live)
           for s, fs in grouped.items()]
    return sorted(out, key=lambda e: (not e.live, e.rule, e.files))


def read_ignore(path: str | Path) -> set[str]:
    """Fingerprints in a .gitleaksignore file (comments and blank lines skipped)."""
    p = Path(path)
    if not p.exists():
        return set()
    lines = (line.split("#", 1)[0].strip() for line in p.read_text(encoding="utf-8").splitlines())
    return {line for line in lines if line}


def gate(findings: list[Finding], ignored: set[str]) -> list[Finding]:
    """The findings that should fail the build: everything not explicitly accepted."""
    return [f for f in findings if f.fingerprint not in ignored]


def normalise(findings: list[Finding], order: list[str]) -> list[dict]:
    """Stable fields only, commits shown as their position in history (#1 is the first commit)."""
    index = {sha: i + 1 for i, sha in enumerate(order)}
    return [{"rule": f.rule, "file": f.file, "line": f.line,
             "commit": f"#{index[f.commit]}" if f.commit else "HEAD"} for f in findings]


def report_lines(exposures: list[Exposure]) -> list[str]:
    return [f"{'LIVE   ' if e.live else 'HISTORY'} {e.rule:<24} {','.join(e.files):<20} {e.action}"
            for e in exposures]
