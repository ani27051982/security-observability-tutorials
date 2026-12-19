"""Recorded OSV-Scanner and pip-audit outputs, normalised and merged, vs the golden file.

Author: Animesh Kumar Dubey

The recorded files are trimmed real outputs (tests/regression/record_scans.py). Replaying them keeps
this test stable while advisory databases grow; the integration test runs the live scanners.
"""

from __future__ import annotations

import datetime as dt

from testkit import golden

from supplychain_depscan import gate
from supplychain_depscan.normalise import from_osv, from_pip_audit, merge, summary


def test_merged_findings_match_golden(recorded):
    merged = merge(from_osv(recorded["osv-scanner"]) + from_pip_audit(recorded["pip-audit"]))
    blocked = gate.blocking(merged, [], dt.date(2026, 12, 19))
    golden(__file__, "findings.json", {"summary": summary(merged), "blocking": [m.row() for m in blocked],
                                       "all": [m.row() for m in merged]})
