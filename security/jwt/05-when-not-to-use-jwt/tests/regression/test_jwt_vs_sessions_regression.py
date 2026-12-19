"""Regression: the size and revocation tables quoted in the README.

Author: Animesh Kumar Dubey
"""

from testkit import golden

from jwt_vs_sessions import measure
from jwt_vs_sessions.decision import RULES


def test_size_table():
    golden(__file__, "sizes.json", measure.size_report())


def test_revocation_table():
    golden(__file__, "revocation.json", measure.revocation_report())


def test_decision_rules():
    golden(__file__, "decision_rules.json", [{"when": f, "use": c, "because": r} for f, c, r in RULES])
