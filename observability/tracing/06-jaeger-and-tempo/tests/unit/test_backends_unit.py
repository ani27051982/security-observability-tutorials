"""Unit tests: parsing both APIs' responses (recorded from the real backends), the clients against a MockTransport.

Author: Animesh Kumar Dubey
"""
import json
from pathlib import Path

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from tracing_backends.clients import Jaeger, NotFound, Tempo
from tracing_backends.emit import checkout_trace, otlp
from tracing_backends.model import hex_id, parse, tree

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
JAEGER = json.loads((FIXTURES / "jaeger_trace.json").read_text())
TEMPO = json.loads((FIXTURES / "tempo_trace.json").read_text())
TID = parse(JAEGER)[0].trace_id


def test_jaeger_and_tempo_responses_parse_to_the_same_spans():
    j, t = parse(JAEGER), parse(TEMPO)
    key = lambda s: s.span_id  # noqa: E731
    assert sorted(j, key=key) == sorted(t, key=key)
    assert tree(j, show=("http.response.status_code",))[-1] == "      payments: charge [SERVER] ERROR {http.response.status_code=503}"


def test_tempo_ids_are_base64_and_jaeger_ids_are_hex():
    raw_tempo = TEMPO["trace"]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"]
    raw_jaeger = JAEGER["result"]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"]
    assert len(raw_tempo) == 24 and len(raw_jaeger) == 32
    assert hex_id(raw_tempo, 16) == hex_id(raw_jaeger, 16) == TID
    assert hex_id("", 8) == ""
    with pytest.raises(ValueError):
        hex_id("AAAA", 16)


def test_numeric_enums_and_missing_fields():
    doc = {"resourceSpans": [{"resource": {}, "scopeSpans": [{"spans": [
        {"traceId": "0" * 31 + "1", "spanId": "0" * 15 + "2", "name": "x", "kind": 3, "status": {"code": 2},
         "attributes": [{"key": "n", "value": {"intValue": "7"}}, {"key": "l", "value": {"arrayValue": {"values": [
             {"stringValue": "a"}]}}}, {"key": "e", "value": {}}]}]}]}]}
    [s] = parse(doc)
    assert (s.kind, s.status, s.attributes) == ("CLIENT", "ERROR", {"n": 7, "l": ["a"], "e": None})
    assert parse({"resourceSpans": [{"scopeSpans": [{"spans": [{"traceId": "1" * 32, "spanId": "2" * 16,
                                                                 "name": "y"}]}]}]})[0].kind == "UNSPECIFIED"


def mock(routes: dict):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        status, body = routes.get(request.url.path, (404, {"error": {"message": "No traces found"}}))
        return httpx.Response(status, json=body)

    return httpx.MockTransport(handler), seen


def test_jaeger_client():
    transport, seen = mock({f"/api/v3/traces/{TID}": (200, JAEGER), "/api/v3/services": (200, {"services": ["b", "a"]}),
                            "/api/v3/traces": (200, JAEGER)})
    j = Jaeger("http://jaeger", transport=transport)
    assert len(j.trace(TID)) == 4 and j.services() == ["a", "b"]
    assert j.search("payments", {"error": "true"}) == [TID]
    assert json.loads(seen[-1].url.params["query.attributes"]) == {"error": "true"}
    with pytest.raises(NotFound):
        j.trace("f" * 32)
    empty, _ = mock({})
    assert Jaeger("http://jaeger", transport=empty).search("x", {}) == []


def test_tempo_client_sends_the_tenant_and_treats_an_empty_trace_as_not_found():
    transport, seen = mock({f"/api/v2/traces/{TID}": (200, TEMPO), "/api/v2/traces/" + "e" * 32: (200, {"trace": {}}),
                            "/api/search": (200, {"traces": [{"traceID": TID.lstrip("0")}]})})
    t = Tempo("http://tempo", tenant="shop", transport=transport)
    assert len(t.trace(TID)) == 4 and seen[0].headers["X-Scope-OrgID"] == "shop"
    assert t.search("{ status = error }") == [TID]
    assert seen[-1].url.params["q"] == "{ status = error }"
    for missing in ("e" * 32, "f" * 32):
        with pytest.raises(NotFound):
            t.trace(missing)


def test_emitting_one_trace_across_three_services():
    exporters = {}
    tid = checkout_trace(lambda service: exporters.setdefault(service, InMemorySpanExporter()))
    names = {svc: [s.name for s in e.get_finished_spans()] for svc, e in exporters.items()}
    assert names == {"frontend": ["POST", "GET /cart/checkout"], "checkout": ["POST /checkout"], "payments": ["charge"]}
    assert {format(s.context.trace_id, "032x") for e in exporters.values() for s in e.get_finished_spans()} == {tid}
    ok = {}
    checkout_trace(lambda service: ok.setdefault(service, InMemorySpanExporter()), fail_payment=False)
    assert ok["payments"].get_finished_spans()[0].status.status_code.name == "UNSET"
    assert otlp("http://c:4318/")("x")._endpoint == "http://c:4318/v1/traces"
