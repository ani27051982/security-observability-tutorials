"""Regression: the 75-day replay (daily table and every policy decision change) against golden files.

Author: Animesh Kumar Dubey

The Java version's test reads the same golden file, so both languages must agree.
"""

from pathlib import Path

from slo_budget import policy, timeline, traffic
from slo_budget.budget import Window, report
from testkit import golden

LESSON = Path(__file__).resolve().parents[2]


def _data():
    return policy.load(LESSON / "budget-policy.yaml"), traffic.generate(traffic.load(LESSON / "scenario.yaml"))


def test_policy_timeline_matches_golden():
    pol, buckets = _data()
    golden(__file__, "policy_timeline.json", timeline.replay(pol, buckets, first_day=30))


def test_reports_at_key_moments_match_golden():
    pol, buckets = _data()
    moments = {"before the bad deploy": 38 * 1440 + 599, "20 minutes into it": 38 * 1440 + 619,
               "end of the leak": 50 * 1440 + 1439, "after the outage": 56 * 1440 + 629, "last minute": 75 * 1440 - 1}
    out = {}
    for slo in pol.slos:
        w = Window.of(slo, buckets)
        out[slo.name] = {k: report(slo, w, m) for k, m in moments.items()}
    golden(__file__, "reports.json", out)
