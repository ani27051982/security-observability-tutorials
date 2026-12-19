"""The recorded Trivy report of the scan target, normalised, and the gate's decision vs golden files.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import datetime as dt

from testkit import golden

from supplychain_imagescan import policy, trivy


def test_findings_and_gate(recorded, lesson):
    found = trivy.findings(recorded)
    accepted = policy.load((lesson / ".trivyignore.yaml").read_text())
    today = dt.date(2026, 12, 19)
    golden(__file__, "trivy_findings.json", {
        "counts": trivy.counts(found),
        "findings": [f"{f.severity:<8} {f.id:<20} {f.package} {f.installed} -> {f.fixed or '-'}" for f in found],
        "blocking_without_acceptances": [f.id for f in policy.blocking(found, [], today)],
        "blocking_with_committed_acceptances": [f.id for f in policy.blocking(found, accepted, today)],
        "blocking_at_high": len(policy.blocking(found, accepted, today, fail_on="HIGH")),
    })
