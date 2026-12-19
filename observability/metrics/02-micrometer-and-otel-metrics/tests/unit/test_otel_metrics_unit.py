"""Unit tests: the OpenTelemetry instruments, their temporality, and the Prometheus names they translate to.

Author: Animesh Kumar Dubey
"""
from fastapi.testclient import TestClient
from opentelemetry.sdk.metrics import Counter, Histogram
from opentelemetry.sdk.metrics.export import AggregationTemporality, InMemoryMetricReader

from metrics_otel.app import create_app
from metrics_otel.naming import prometheus_name, unit_suffix
from metrics_otel.telemetry import INSTRUMENTS, make_provider


def collect(reader) -> dict:
    data = reader.get_metrics_data()
    out = {}
    for rm in data.resource_metrics:
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                out[m.name] = m
    return out


def drive(reader, orders=3):
    client = TestClient(create_app(make_provider("checkout-otel", reader)))
    for _ in range(orders):
        assert client.post("/checkout", params={"items": 10}, content=b"x" * 100).json() == {"placed": True}
    return client


def test_instruments_units_and_attributes():
    reader = InMemoryMetricReader()
    drive(reader)
    metrics = collect(reader)
    assert {(name, metrics[name].unit) for name, _, _ in INSTRUMENTS} == {(n, u) for n, _, u in INSTRUMENTS}
    placed = metrics["orders.placed"].data
    assert placed.is_monotonic and placed.aggregation_temporality == AggregationTemporality.CUMULATIVE
    assert placed.data_points[0].value == 3 and dict(placed.data_points[0].attributes) == {"payment.method": "card"}
    assert metrics["orders.in_flight"].data.is_monotonic is False
    assert metrics["network.io"].data.data_points[0].value == 900
    assert metrics["queue.utilization"].data.data_points[0].value == 0.3
    duration = metrics["http.server.request.duration"].data.data_points[0]
    assert duration.explicit_bounds[:3] == (0.005, 0.01, 0.025) and duration.count == 3
    assert dict(duration.attributes) == {"http.request.method": "POST", "http.route": "/checkout",
                                         "http.response.status_code": 200}


def test_delta_temporality_resets_every_collection_and_cumulative_does_not():
    cumulative, delta = InMemoryMetricReader(), InMemoryMetricReader(
        preferred_temporality={Counter: AggregationTemporality.DELTA, Histogram: AggregationTemporality.DELTA})
    for reader in (cumulative, delta):
        client = drive(reader, orders=2)
        first = collect(reader)["orders.placed"].data.data_points[0].value
        client.post("/checkout")
        second = collect(reader)["orders.placed"].data.data_points[0].value
        reader.values = (first, second)
    assert cumulative.values == (2, 3)  # what Prometheus expects: a running total
    assert delta.values == (2, 1)  # increments since the last export: a plain Prometheus drops these


def test_prometheus_names():
    assert prometheus_name("http.server.request.duration", "s", "histogram") == "http_server_request_duration_seconds"
    assert prometheus_name("orders.placed", "{order}", "counter") == "orders_placed_total"
    assert prometheus_name("orders.in_flight", "{order}", "updowncounter") == "orders_in_flight"
    assert prometheus_name("network.io", "By", "counter") == "network_io_bytes_total"
    assert prometheus_name("queue.utilization", "1", "gauge") == "queue_utilization_ratio"
    assert prometheus_name("jvm.memory.used_bytes", "By", "gauge") == "jvm_memory_used_bytes"  # no double suffix
    assert prometheus_name("requests_total", "", "counter") == "requests_total"
    assert unit_suffix("By/s") == "bytes_per_second" and unit_suffix("1/s") == "per_second"
    assert unit_suffix("{request}") == "" and unit_suffix("widgets") == "widgets"


def test_provider_with_otlp_endpoint_and_health(monkeypatch):
    provider = make_provider("x", endpoint="http://127.0.0.1:9/v1/metrics", interval_ms=60_000, delta=True)
    assert provider.get_meter("x") is not None
    provider.shutdown(timeout_millis=100)
    import importlib

    import metrics_otel.app as module

    monkeypatch.delenv("OTLP_METRICS_ENDPOINT", raising=False)
    module = importlib.reload(module)
    assert TestClient(module.app).get("/healthz").json() == {"status": "ok"}
