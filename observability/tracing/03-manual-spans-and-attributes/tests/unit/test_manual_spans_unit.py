"""Unit tests: attributes, events, exceptions, links, limits, and what the redactor removes.

Author: Animesh Kumar Dubey
"""
import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from tracing_manual import payments
from tracing_manual.redact import RedactingExporter, luhn, redact_attributes, redact_value

CARD = "4111 1111 1111 1111"  # the public Visa test number; passes the Luhn check
ORDER_ID = "4111111111111112"  # 16 digits, fails Luhn: must not be treated as a card
PAY = {"card_number": CARD, "amount_cents": 4999, "currency": "EUR", "email": "ana@shop.example"}


@pytest.fixture()
def traced(monkeypatch):
    def make(redact=True, debug=False):
        monkeypatch.setenv("PAYMENTS_DEBUG_BODY", "1" if debug else "0")
        exp = InMemorySpanExporter()
        payments.configure(exp, redact=redact)
        return TestClient(payments.app), exp
    return make


def by_name(exp):
    return {s.name: s for s in exp.get_finished_spans()}


def all_values(exp):
    out = []
    for s in exp.get_finished_spans():
        out += [str(v) for v in s.attributes.values()]
        for e in s.events:
            out += [str(v) for v in e.attributes.values()]
    return " ".join(out)


def test_an_authorized_payment(traced):
    client, exp = traced()
    r = client.post("/pay", json=PAY)
    assert r.status_code == 201 and r.json() == {"status": "authorized", "auth": "auth-1111"}
    spans = by_name(exp)
    auth = spans["payment.authorize"]
    assert dict(auth.attributes) == {"app.payment.amount_cents": 4999, "app.payment.currency": "EUR",
                                     "app.card.brand": "visa", "app.card.last4": "1111",
                                     "app.payment.outcome": "authorized"}
    assert [e.name for e in auth.events] == ["fraud.checked"]
    assert auth.events[0].attributes["app.fraud.score"] == 0.05
    assert spans["POST"].parent.span_id == auth.context.span_id
    assert spans["POST /pay"].attributes["http.response.status_code"] == 201


def test_a_timeout_is_recorded_as_an_exception_event_with_an_error_status(traced):
    client, exp = traced()
    r = client.post("/pay", json={**PAY, "card_number": "4000000000000005"})
    assert r.status_code == 504
    spans = by_name(exp)
    gw = spans["POST"]
    assert gw.status.status_code.name == "ERROR" and gw.status.description == "gateway timeout"
    [exc] = [e for e in gw.events if e.name == "exception"]  # exactly one, not one per context manager
    assert exc.attributes["exception.type"].endswith("GatewayTimeout")
    assert exc.attributes["exception.message"] == "acquirer did not answer in 3000 ms"
    assert "Traceback" in exc.attributes["exception.stacktrace"]
    assert spans["payment.authorize"].status.description == "authorization failed"
    assert not [e for e in spans["payment.authorize"].events if e.name == "exception"]  # recorded once
    assert spans["POST /pay"].status.status_code.name == "ERROR"


def test_a_blocked_payment_is_an_outcome_not_an_error(traced):
    client, exp = traced()
    r = client.post("/pay", json={**PAY, "amount_cents": 95_000, "email": "x@bad.test"})
    assert r.status_code == 402
    auth = by_name(exp)["payment.authorize"]
    assert auth.attributes["app.payment.outcome"] == "blocked" and auth.status.status_code.name == "UNSET"


def test_settlement_links_to_every_payment_it_settles(traced):
    client, exp = traced()
    for _ in range(3):
        client.post("/pay", json=PAY)
    assert client.post("/settle").json() == {"settled": 3}
    finished = exp.get_finished_spans()
    batch = finished[-1]
    paid = {s.context.trace_id for s in finished if s.name == "payment.authorize"}
    assert batch.parent is None and batch.context.trace_id not in paid
    assert {link.context.trace_id for link in batch.links} == paid
    assert all(link.attributes["app.link.reason"] == "settles" for link in batch.links)


def test_debug_body_leaks_the_card_and_email_without_redaction(traced):
    client, exp = traced(redact=False, debug=True)
    client.post("/pay", json=PAY)
    leaked = all_values(exp)
    assert CARD in leaked and "ana@shop.example" in leaked


def test_the_redacting_exporter_removes_them(traced):
    client, exp = traced(redact=True, debug=True)
    client.post("/pay", json=PAY)
    values = all_values(exp)
    assert CARD not in values and "ana@shop.example" not in values
    assert "[REDACTED:card_number]" in values and "[REDACTED:email]" in values
    redactor = payments._state["exporter"]
    assert isinstance(redactor, RedactingExporter) and redactor.hits == {"card_number": 1, "email": 2}


@pytest.mark.parametrize("key,value,expected,hits", [
    ("app.order.id", ORDER_ID, ORDER_ID, []),
    ("app.note", f"card {CARD} ok", "card [REDACTED:card_number] ok", ["card_number"]),
    ("http.request.header.authorization", "Bearer abc", "[REDACTED:key]", ["key"]),
    ("app.token", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln", "[REDACTED:jwt]", ["jwt"]),
    ("app.cfg", "key=AKIAIOSFODNN7EXAMPLE", "key=[REDACTED:aws_key_id]", ["aws_key_id"]),
    ("app.count", 7, 7, []),
    ("app.list", ("a@b.example", "x"), ("[REDACTED:email]", "x"), ["email"]),
])
def test_redaction_rules(key, value, expected, hits):
    assert redact_value(key, value) == (expected, hits)


def test_luhn_and_bulk_redaction():
    assert luhn("4111111111111111") and not luhn("4111111111111112")
    assert redact_attributes({"password": "x", "ok": "y"}) == ({"password": "[REDACTED:key]", "ok": "y"}, ["key"])
    assert redact_attributes(None) == ({}, [])


def test_span_limits_truncate_long_values_and_drop_extra_attributes():
    exp = InMemorySpanExporter()
    tracer = TracerProvider(span_limits=payments.LIMITS)
    tracer.add_span_processor(SimpleSpanProcessor(exp))
    with tracer.get_tracer("t").start_as_current_span("big") as span:
        span.set_attribute("app.request.body", "x" * 10_000)
        for i in range(40):
            span.set_attribute(f"app.extra.{i:02d}", i)
    s = exp.get_finished_spans()[0]
    assert len(s.attributes["app.request.body"]) == 256
    assert len(s.attributes) == 32 and s.dropped_attributes == 9


def test_redacting_exporter_shutdown_and_health(traced):
    client, exp = traced()
    assert client.get("/healthz").json() == {"status": "ok"}
    payments._state["exporter"].shutdown()
    assert payments.card_brand("5100") == "mastercard" and payments.card_brand("9") == "other"
    provider = payments.configure(InMemorySpanExporter(), batch=True)
    provider.shutdown()
