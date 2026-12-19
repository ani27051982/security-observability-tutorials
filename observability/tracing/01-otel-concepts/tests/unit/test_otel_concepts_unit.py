"""Unit tests: the span tree, the resource, semantic conventions and status rules, all in memory.

Author: Animesh Kumar Dubey
"""
import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, StatusCode

from tracing_concepts import shop
from tracing_concepts.telemetry import (SpanView, check_tree, http_span_status, lint_attributes, make_provider,
                                        otlp_size, render, view)

GOOD = {"items": [{"sku": "A1", "cents": 1250}, {"sku": "B2", "cents": 750}], "card": "4242-4242-4242-4242"}


@pytest.fixture()
def exporter():
    exp = InMemorySpanExporter()
    shop.configure(exp)
    return exp


@pytest.fixture()
def client():
    return TestClient(shop.app)


def spans_of(exporter):
    return [view(s) for s in exporter.get_finished_spans()]


def test_a_checkout_is_one_trace_with_one_server_root(exporter, client):
    r = client.post("/checkout", json=GOOD)
    assert r.status_code == 201 and r.json() == {"status": "paid", "cents": 2000}
    spans = spans_of(exporter)
    assert render(spans) == [
        "POST /checkout [SERVER] UNSET",
        "  inventory.reserve [INTERNAL] UNSET",
        "  SELECT orders [CLIENT] UNSET",
        "  POST [CLIENT] UNSET",
    ]
    assert check_tree(spans) == []
    assert len({s.trace_id for s in spans}) == 1


def test_the_resource_is_on_the_provider_not_on_the_spans(exporter, client):
    client.post("/checkout", json=GOOD)
    finished = exporter.get_finished_spans()
    resource = finished[0].resource.attributes
    assert resource["service.name"] == "shop" and resource["service.version"] == "1.4.0"
    assert resource["deployment.environment.name"] == "dev"
    assert all(s.resource is finished[0].resource for s in finished)
    assert all("service.name" not in (s.attributes or {}) for s in finished)


def test_the_spans_use_stable_semantic_conventions(exporter, client):
    client.post("/checkout", json=GOOD)
    for s in exporter.get_finished_spans():
        assert lint_attributes(dict(s.attributes)) == [], s.name
    db = next(s for s in exporter.get_finished_spans() if s.name == "SELECT orders")
    assert "$1" in db.attributes["db.query.text"]  # parameters, never values


def test_lint_finds_renamed_and_misplaced_attributes():
    found = lint_attributes({"http.method": "GET", "http.status_code": 200, "service.name": "x", "ok.attr": 1})
    assert found == ["http.method is deprecated, use http.request.method",
                     "http.status_code is deprecated, use http.response.status_code",
                     "service.name belongs on the Resource, not on a span"]


@pytest.mark.parametrize("kind,code,expected", [
    (SpanKind.SERVER, 200, StatusCode.UNSET), (SpanKind.SERVER, 404, StatusCode.UNSET),
    (SpanKind.SERVER, 500, StatusCode.ERROR), (SpanKind.CLIENT, 404, StatusCode.ERROR),
    (SpanKind.CLIENT, 302, StatusCode.UNSET), (SpanKind.CLIENT, 503, StatusCode.ERROR),
])
def test_http_status_rule(kind, code, expected):
    assert http_span_status(kind, code) == expected


def test_a_declined_card_is_an_error_for_the_client_span_only(exporter, client):
    r = client.post("/checkout", json={**GOOD, "card": "4000-0000-0000-0002"})
    assert r.status_code == 402
    by_name = {s.name: s for s in spans_of(exporter)}
    assert by_name["POST"].status == "ERROR" and by_name["POST"].attributes["http.response.status_code"] == 402
    assert by_name["POST /checkout"].status == "UNSET"


def test_a_payments_outage_is_an_error_on_both_sides(exporter, client):
    r = client.post("/checkout", json={**GOOD, "card": "4000-0000-0000-0119"})
    assert r.status_code == 502
    statuses = {s.name: s.status for s in spans_of(exporter)}
    assert statuses["POST"] == "ERROR" and statuses["POST /checkout"] == "ERROR"


def test_a_bad_request_is_a_single_span(exporter, client):
    assert client.post("/checkout", json={"items": []}).status_code == 400
    assert render(spans_of(exporter), show=["http.response.status_code"]) == [
        "POST /checkout [SERVER] UNSET {http.response.status_code=400}"]


def test_check_tree_reports_broken_traces():
    a = SpanView("a", "SERVER", "t1", "01", "", 0, 10, "UNSET")
    b = SpanView("b", "CLIENT", "t1", "02", "01", 5, 20, "UNSET")
    c = SpanView("c", "SERVER", "t2", "03", "99", 0, 1, "UNSET")
    assert check_tree([a, b, c]) == ["spans belong to more than one trace", "expected one root, found 2",
                                     "b is not inside its parent a"]
    assert render([a, c]) == ["a [SERVER] UNSET", "c [SERVER] UNSET (orphan)"]


def test_the_resource_is_sent_once_per_batch_not_once_per_span():
    exp = InMemorySpanExporter()
    tracer = make_provider(exp, "shop", "1.4.0", "dev").get_tracer("t")
    for i in range(100):
        with tracer.start_as_current_span("op", attributes={"i": i}):
            pass
    spans = exp.get_finished_spans()
    one, hundred = otlp_size(spans[:1]), otlp_size(spans)
    per_span = (hundred - one) / 99
    assert per_span < one / 2  # the resource and scope are paid for once


def test_health_and_batch_provider(exporter, client):
    assert client.get("/healthz").json() == {"status": "ok"}
    provider = make_provider(InMemorySpanExporter(), "s", "1", "dev", batch=True)
    assert provider.shutdown() is None
