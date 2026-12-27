"""Unit tests: the OpenTelemetry instruments, their temporality, and the Prometheus names they translate to.

Author: Animesh Kumar Dubey
"""
import asyncio

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.metrics import Counter, Histogram
from opentelemetry.sdk.metrics.export import AggregationTemporality, InMemoryMetricReader
from starlette.requests import ClientDisconnect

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


def durations(reader) -> list[dict]:
    return [dict(p.attributes) for p in collect(reader)["http.server.request.duration"].data.data_points]


def test_a_crash_is_recorded_as_a_500_with_its_error_type():
    reader = InMemoryMetricReader()
    app = create_app(make_provider("checkout-otel", reader))

    @app.get("/crash")
    def crash():
        raise RuntimeError("bug")

    assert TestClient(app, raise_server_exceptions=False).get("/crash").status_code == 500
    assert durations(reader) == [{"http.request.method": "GET", "http.route": "/crash", "http.response.status_code": 500,
                                  "error.type": "RuntimeError"}]


def test_a_client_that_hangs_up_is_recorded_without_a_status_and_leaves_no_order_in_flight():
    reader = InMemoryMetricReader()
    app = create_app(make_provider("checkout-otel", reader))
    incoming = [{"type": "http.request", "body": b"half an ord", "more_body": True}, {"type": "http.disconnect"}]
    sent = []

    async def receive():
        return incoming.pop(0)

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/checkout", "query_string": b"", "headers": [], "app": app,
             "http_version": "1.1", "scheme": "http", "server": ("test", 80), "client": ("127.0.0.1", 5000), "root_path": ""}
    with pytest.raises(ClientDisconnect):
        asyncio.run(app(scope, receive, send))
    assert collect(reader)["orders.in_flight"].data.data_points[0].value == 0
    assert durations(reader) == [{"http.request.method": "POST", "http.route": "/checkout", "error.type": "ClientDisconnect"}]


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
    # as Prometheus 3.17 stores them: a unit or "total" anywhere in the name counts, and only as a whole word
    assert prometheus_name("jvm.memory.bytes.used", "By", "gauge") == "jvm_memory_bytes_used"
    assert prometheus_name("cache.kilobytes", "By", "gauge") == "cache_kilobytes_bytes"
    assert prometheus_name("jobs.total.count", "{job}", "counter") == "jobs_count_total"
    assert prometheus_name("line.speed", "bit/s", "gauge") == "line_speed_bit_per_second"
    assert prometheus_name("disk.size", "TiBy", "gauge") == "disk_size_tibibytes"
    assert prometheus_name("5xx.responses", "", "counter") == "_5xx_responses_total"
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
