"""Regression: series, exposition size and estimated Prometheus memory for both versions, at three traffic sizes.

Author: Animesh Kumar Dubey
"""
from testkit import golden

from metrics_cardinality.simulate import simulate


def test_cardinality_table():
    golden(__file__, "cardinality.json", {
        f"{n} requests, {min(n, 2_000)} users": {"naive": simulate("naive", requests=n, users=min(n, 2_000)),
                                                 "fixed": simulate("fixed", requests=n, users=min(n, 2_000))}
        for n in (500, 2_000, 5_000)})
