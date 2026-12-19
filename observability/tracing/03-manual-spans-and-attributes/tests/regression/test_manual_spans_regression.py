"""Regression: what actually leaves the process for each payment outcome, after redaction, vs golden files.

Author: Animesh Kumar Dubey
"""
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from testkit import golden

from tracing_manual import payments

CASES = {
    "authorized": {"card_number": "4111 1111 1111 1111", "amount_cents": 4999, "email": "ana@shop.example"},
    "gateway_timeout": {"card_number": "4000000000000005", "amount_cents": 1000, "email": "bo@shop.example"},
    "blocked": {"card_number": "5555555555554444", "amount_cents": 95000, "email": "x@bad.test"},
}


def exported(span) -> dict:
    events = []
    for e in span.events:
        attrs = {k: v for k, v in e.attributes.items() if k != "exception.stacktrace"}
        events.append({"name": e.name, "attributes": attrs})
    return {"name": span.name, "kind": span.kind.name, "status": span.status.status_code.name,
            "status_description": span.status.description, "attributes": dict(span.attributes), "events": events}


def test_exported_spans_per_outcome_with_debug_body_on(monkeypatch):
    monkeypatch.setenv("PAYMENTS_DEBUG_BODY", "1")
    recorded = {}
    for case, body in CASES.items():
        exp = InMemorySpanExporter()
        payments.configure(exp, redact=True)
        code = TestClient(payments.app).post("/pay", json={**body, "currency": "EUR"}).status_code
        recorded[case] = {"http_status": code, "spans": [exported(s) for s in exp.get_finished_spans()],
                          "redaction_hits": dict(sorted(payments._state["exporter"].hits.items()))}
    golden(__file__, "exported_spans.json", recorded)
