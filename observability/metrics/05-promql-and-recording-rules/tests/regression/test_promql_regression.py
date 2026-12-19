"""Regression: the alert expressions for a 99.9% and a 99.5% objective (the thresholds are where mistakes hide).

Author: Animesh Kumar Dubey
"""
from testkit import golden

from metrics_promql.slo import SLO, alert_rules


def test_alert_expressions():
    golden(__file__, "alert_expressions.json", {
        f"{objective}": {r["alert"]: r["expr"] for r in alert_rules(SLO("OrdersAvailability", "orders", objective))}
        for objective in (0.999, 0.995)})
