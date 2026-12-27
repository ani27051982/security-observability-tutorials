"""Unit tests: the exemplar carries the span's trace id, logs carry it too, and each investigation step on recorded responses.

Author: Animesh Kumar Dubey
"""
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from collector_correlation import app as shop
from collector_correlation.correlate import investigate, log_lines, logql, slow_exemplars, slowest_child, spans

FIX = Path(__file__).resolve().parents[1] / "fixtures"
EXEMPLARS, TRACE, LOGS = (json.loads((FIX / n).read_text()) for n in ("exemplars.json", "tempo_trace.json", "loki_logs.json"))


@pytest.fixture()
def signals():
    s, m, lg = InMemorySpanExporter(), InMemoryMetricReader(), InMemoryLogRecordExporter()
    shop.install(s, m, lg)
    yield TestClient(shop.app), s, m, lg
    shop.shutdown()


def points(reader):
    return [dp for rm in reader.get_metrics_data().resource_metrics for sm in rm.scope_metrics
            for m in sm.metrics for dp in m.data.data_points]


def test_the_exemplar_points_at_the_slow_request(signals):
    client, spans_, metrics, logs = signals
    fast = client.post("/checkout?payments_delay_ms=1").json()
    slow = client.post("/checkout?payments_delay_ms=560&customer=c-7").json()
    [dp] = points(metrics)
    assert dict(dp.attributes) == {"http.route": "/checkout"}       # no customer id in the series
    by_trace = {format(e.trace_id, "032x"): e for e in dp.exemplars}
    assert slow["trace_id"] in by_trace and by_trace[slow["trace_id"]].value > 0.56
    assert fast["trace_id"] in by_trace or len(dp.exemplars) >= 1
    root = next(s for s in spans_.get_finished_spans() if s.name == "POST /checkout"
                and format(s.context.trace_id, "032x") == slow["trace_id"])
    assert by_trace[slow["trace_id"]].span_id == root.context.span_id


def test_every_log_line_carries_its_trace_and_span(signals):
    client, spans_, _, logs = signals
    tid = client.post("/checkout?payments_delay_ms=520").json()["trace_id"]
    records = [r.log_record for r in logs.get_finished_logs()]
    assert [r.severity_text for r in records] == ["INFO", "WARN", "INFO"]
    assert {format(r.trace_id, "032x") for r in records} == {tid}
    charge = next(s for s in spans_.get_finished_spans() if s.name == "payments.charge")
    assert records[1].span_id == charge.context.span_id and "double-charge" in records[1].body
    assert client.get("/healthz").json() == {"status": "ok"}


def test_step_1_slow_exemplars_from_prometheus():
    [worst] = slow_exemplars(EXEMPLARS, 0.5)
    assert worst.seconds > 0.8 and worst.bucket_le == "1" and len(worst.trace_id) == 32
    assert len(slow_exemplars(EXEMPLARS, 0.0)) > 1 and slow_exemplars({}, 0.5) == []
    dup = {"data": [{"seriesLabels": {"le": "1"}, "exemplars": [
        {"labels": {"trace_id": "a"}, "value": "0.6"}, {"labels": {"trace_id": "a"}, "value": "0.9"},
        {"labels": {}, "value": "5"}]}]}
    assert [(e.trace_id, e.seconds) for e in slow_exemplars(dup, 0.5)] == [("a", 0.9)]


def test_step_2_the_slowest_child_span_from_tempo():
    culprit = slowest_child(TRACE)
    assert culprit["name"] == "payments.charge" and culprit["ms"] > 790
    assert sorted(s["name"] for s in spans(TRACE)) == ["POST /checkout", "inventory.reserve", "payments.charge"]


def test_step_3_the_logs_of_that_trace_from_loki():
    lines = log_lines(LOGS)
    assert [line["severity"] for line in lines] == ["INFO", "WARN", "INFO"]
    assert lines[1]["span_id"] == slowest_child(TRACE)["span_id"]
    assert logql("svc", "ab") == '{service_name="svc"} | trace_id="ab"'


def test_the_whole_investigation_on_recorded_responses():
    worst = slow_exemplars(EXEMPLARS, 0.5)[0]
    routes = {"/api/v1/query_exemplars": EXEMPLARS, f"/api/v2/traces/{worst.trace_id}": TRACE,
              "/loki/api/v1/query_range": LOGS}

    def client(empty=False, extra=None):
        def handle(req):
            return httpx.Response(200, json={} if empty else {**routes, **(extra or {})}[req.url.path])
        return httpx.Client(base_url="http://x", transport=httpx.MockTransport(handle))

    report = investigate(client(), client(), client(), service=shop.SERVICE)
    assert report["found"] and report["slowest_span"] == "payments.charge"
    assert [line["severity"] for line in report["logs"]] == ["WARN"] and report["all_logs"] == 3
    assert investigate(client(empty=True), client(), client(), service="x") == {"found": False}

    # The slowest exemplar's trace was sampled out: Tempo answers 200 with an empty trace. Take the next one.
    gone = {"seriesLabels": {"le": "2.5"}, "exemplars": [{"labels": {"trace_id": "f" * 32}, "value": "2.0"}]}
    sampled = {"/api/v1/query_exemplars": {"data": [gone, *EXEMPLARS["data"]]}, f"/api/v2/traces/{'f' * 32}": {"trace": {}}}
    prometheus, tempo = client(extra=sampled), client(extra=sampled)
    assert investigate(prometheus, tempo, client(), service=shop.SERVICE)["trace_id"] == worst.trace_id
    sampled["/api/v1/query_exemplars"] = {"data": [gone]}
    assert investigate(client(extra=sampled), tempo, client(), service=shop.SERVICE) == {"found": False}
