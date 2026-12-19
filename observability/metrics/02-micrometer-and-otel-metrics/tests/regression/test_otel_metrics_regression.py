"""Regression: the naming table Prometheus applies to OTLP metrics, and what the Java app's Micrometer
registry is expected to produce for the same instruments.

Author: Animesh Kumar Dubey
"""
from testkit import golden

from metrics_otel.naming import prometheus_name
from metrics_otel.telemetry import INSTRUMENTS

EXTRA = [("process.cpu.time", "s", "counter"), ("system.network.io", "By", "counter"), ("db.client.operation.duration", "s", "histogram"),
         ("http.client.open_connections", "{connection}", "updowncounter"), ("jvm.cpu.recent_utilization", "1", "gauge"),
         ("messaging.process.rate", "{message}/s", "gauge")]


def test_naming_table():
    golden(__file__, "prometheus_names.json",
           {f"{name} [{unit}] {kind}": prometheus_name(name, unit, kind) for name, kind, unit in INSTRUMENTS}
           | {f"{name} [{unit}] {kind}": prometheus_name(name, unit, kind) for name, unit, kind in EXTRA})
