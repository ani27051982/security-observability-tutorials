"""Regression: the queries and layout of every panel (what a reviewer reads in a dashboard diff).

Author: Animesh Kumar Dubey
"""
from testkit import golden

from metrics_dashboards.builder import red_overview


def test_panels():
    golden(__file__, "panels.json", [{"id": p["id"], "title": p["title"], "type": p["type"], "gridPos": p["gridPos"],
                                      "queries": [t["expr"] for t in p["targets"]]} for p in red_overview().to_dict()["panels"]])
