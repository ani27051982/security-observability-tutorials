"""The findings for the throwaway repository, normalised (rule, file, line, commit #) vs the golden file.

Author: Animesh Kumar Dubey

A new gitleaks release that changes a built-in rule shows up here as a diff to review.
"""

from __future__ import annotations

from testkit import golden, need

from secrets_leak_scan import gitleaks as gl
from secrets_leak_scan import triage as tr


def test_findings_match_golden(leaky_repo, lesson):
    need("gitleaks")
    config = lesson / ".gitleaks.toml"
    order = gl.commit_order(leaky_repo)
    history = gl.scan(leaky_repo, "git", config).findings
    head = gl.scan(leaky_repo, "dir", config).findings
    golden(__file__, "findings.json", {
        "history": tr.normalise(history, order),
        "head": tr.normalise(head, order),
        "default_rules_only": tr.normalise(gl.scan(leaky_repo, "git").findings, order),
        "triage": [{"rule": e.rule, "files": list(e.files), "live": e.live} for e in tr.triage(history, head)],
    })
