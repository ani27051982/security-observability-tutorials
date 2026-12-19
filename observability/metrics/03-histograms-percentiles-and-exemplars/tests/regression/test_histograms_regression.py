"""Regression: every estimate of the fleet's p50 and p99 and its error, for a fixed seed.

Author: Animesh Kumar Dubey
"""
from testkit import golden

from metrics_histograms.quantiles import fleet, report


def test_fleet_estimates():
    data = fleet()
    golden(__file__, "fleet_quantiles.json", {"p99": report(data, 0.99), "p50": report(data, 0.5)})
