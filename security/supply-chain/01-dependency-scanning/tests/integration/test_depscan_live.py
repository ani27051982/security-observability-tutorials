"""The live scanners against the old targets: every watch-list advisory is found, by the right tools.

Author: Animesh Kumar Dubey

Needs network (OSV databases, PyPI). Asserts a lower bound (the watch list), not exact counts:
advisory databases only grow, so an exact count would break every week.
"""

from __future__ import annotations

import datetime as dt

from testkit import need

from supplychain_depscan import gate
from supplychain_depscan.normalise import merge
from supplychain_depscan.scan import scan


def test_live_scan_finds_the_watchlist(lesson, tmp_path, watchlist):
    need("osv-scanner")
    need("pip-audit")
    findings, _, _ = scan(lesson / "targets", tmp_path / "osv-db")
    merged = merge(findings)
    have = {(f"{m.ecosystem}/{m.package}", cve) for m in merged for cve in m.ids}
    for pkg, cve in watchlist.items():
        assert (pkg, cve) in have, f"{cve} not reported for {pkg}"
    py = [m for m in merged if m.ecosystem == "PyPI"]
    assert sum("pip-audit" in m.tools and "osv-scanner" in m.tools for m in py) >= len(py) * 0.8
    blocked = {m.primary for m in gate.blocking(merged, [], dt.date.today())}
    assert {"CVE-2021-44228", "CVE-2022-42889"} <= blocked
