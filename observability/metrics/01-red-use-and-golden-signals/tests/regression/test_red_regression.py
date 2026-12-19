"""Regression: the metric names, types and label names the app exposes (the contract the Java app and the
dashboards depend on), and the outage numbers.

Author: Animesh Kumar Dubey
"""
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry
from prometheus_client.parser import text_string_to_metric_families
from testkit import golden

from metrics_red.app import create_app
from metrics_red.signals import SIGNALS, mean_latency
from test_red_unit import FakeClock


def test_metric_contract():
    registry = CollectorRegistry()
    c = TestClient(create_app(registry, clock=FakeClock()))
    c.get("/orders/o-1")
    c.post("/orders/o-1/pay", params={"fail": True})
    contract = {}
    for family in text_string_to_metric_families(c.get("/metrics").text):
        labels = sorted({k for s in family.samples for k in s.labels if k != "le"})
        contract[family.name] = {"type": family.type, "labels": labels,
                                 "samples": sorted({s.name for s in family.samples})}
    golden(__file__, "metric_contract.json", contract)


def test_signal_queries():
    golden(__file__, "signals.json", SIGNALS)


def test_outage_numbers():
    rows = {}
    for error_share in (0, 10, 50, 90):
        registry = CollectorRegistry()
        c = TestClient(create_app(registry, clock=FakeClock(), work_ms=200, fail_ms=5))
        for i in range(100):
            if i < error_share:
                c.post(f"/orders/o-{i}/pay", params={"fail": True})
            else:
                c.get(f"/orders/o-{i}")
        rows[f"{error_share}% errors"] = {"mean_all_ms": round(mean_latency(registry) * 1000, 1),
                                          "mean_success_ms": round(mean_latency(registry, outcome="SUCCESS") * 1000, 1)}
    golden(__file__, "outage_latency.json", rows)
