"""Regression: the measured trade-off table and the closed-form capacity table.

Author: Animesh Kumar Dubey
"""

from testkit import golden

from jwt_revocation import tradeoffs


def test_strategy_simulation():
    rows = [tradeoffs.simulate(ttl, s) for ttl in (300, 900, 3600) for s in tradeoffs.STRATEGIES]
    golden(__file__, "strategy_simulation.json", rows)


def test_capacity_table():
    golden(__file__, "capacity_table.json", tradeoffs.exposure_table())
