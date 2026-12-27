"""Unit tests: attributes, events, exceptions, links, limits, and what the redactor removes.

Author: Animesh Kumar Dubey
"""
import random
import re
import time

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanContext

from tracing_manual import payments
from tracing_manual.redact import VALUE_RULES, RedactingExporter, luhn, redact_attributes, redact_value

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
    ("app.file", "ana@shop.example_2026 a@b.com.x@c.com", "[REDACTED:email]_2026 [REDACTED:email][REDACTED:email]",
     ["email"] * 3),
    ("app.note", "session-eyJhbGciOi.eyJzdWIi.c2ln user@host", "session-[REDACTED:jwt] user@host", ["jwt"]),
    ("app.user", "jos\u00e9@shop.example, ana@b\u00fccher.example", "[REDACTED:email], [REDACTED:email]", ["email"] * 2),
    ("url.query", "email=ana.b%40shop.example&page=2", "email=[REDACTED:email]&page=2", ["email"]),  # as clients send it
    ("app.note", f"{CARD} 12/27", "[REDACTED:card_number] 12/27", ["card_number"]),  # the expiry must not hide the card
    ("app.note", "2026-12-27-4111-1111-1111-1111-9", "2026-12-27-[REDACTED:card_number]-9", ["card_number"]),
    ("app.note", f"{ORDER_ID} 12/27", f"{ORDER_ID} 12/27", []),
    ("app.note", "\u5361\u53f74111111111111111", "\u5361\u53f7[REDACTED:card_number]", ["card_number"]),  # no space in between
    ("app.count", 7, 7, []),
    ("app.list", ("a@b.example", "x"), ("[REDACTED:email]", "x"), ["email"]),
])
def test_redaction_rules(key, value, expected, hits):
    assert redact_value(key, value) == (expected, hits)


@pytest.mark.parametrize("piece", ["a.", "a@a.", "a%40a.", "eyJaaaaa-", "eyJaaaaa."])
def test_crafted_text_costs_about_as_much_as_ordinary_text(piece):
    """An exception message or a debug attribute can carry text the caller chose; no rule may start again at every piece."""
    def text(unit):
        return (unit * (32_000 // len(unit) + 1))[:32_000]

    best = {}
    for _ in range(3):
        for kind, value in (("crafted", text(piece)), ("ordinary", text("order o-17 for ana@shop.example, "))):
            start = time.perf_counter()
            redact_value("app.note", value)
            best[kind] = min(best.get(kind, 1e9), time.perf_counter() - start)
    assert best["crafted"] < 15 * best["ordinary"], best


@pytest.mark.parametrize("piece", ["1 1-", "1234 "])
def test_the_cost_of_the_card_rule_grows_with_the_length_and_not_with_its_square(piece):
    """It tries each group of digits with the four after it, which costs more than reading past ordinary words: compare it
    with itself. 32 times the text takes about 33 times as long; a rule that tried every later group would take 1,000."""
    def cost(length):
        text, best = (piece * length)[:length], float("inf")
        for _ in range(5):
            start = time.perf_counter()
            redact_value("app.note", text)
            best = min(best, time.perf_counter() - start)
        return best

    assert cost(32_000) < 320 * cost(1_000)


def test_the_rules_find_exactly_what_the_slow_and_obvious_ones_do():
    """The reference (the first version of the two rules) starts again at every character: the square of the length."""
    local, domain = r"[A-Za-z0-9._%+\u0080-\U0010ffff-]", r"[A-Za-z0-9.\u0080-\U0010ffff-]+\.[A-Za-z\u0080-\U0010ffff]{2,}"
    slow = {"jwt": re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+"),
            "email": re.compile(f"{local}+@{domain}|{local}*?%40{domain}")}
    pieces = ["a", "Z", "7", ".", "-", "_", "+", "%40", "@", "@", ":", " ", "\u00e9", "jane.doe", "example.com", ".com", "a@b.co",
              "eyJ", "eyJabcde", ".abcde", ".eyJabcde", ".sig"]
    rng, found = random.Random(20261227), {"jwt": 0, "email": 0}
    for _ in range(20_000):
        text = "".join(rng.choices(pieces, k=rng.randint(2, 12)))
        for name, reference in slow.items():
            expected = [m.span() for m in reference.finditer(text)]
            found[name] += bool(expected)
            assert [m.span("secret") for m in VALUE_RULES[name].finditer(text) if m["secret"]] == expected, (name, text)
    assert min(found.values()) > 100, found


def test_luhn_and_bulk_redaction():
    assert luhn("4111111111111111") and not luhn("4111111111111112")
    assert redact_attributes({"password": "x", "ok": "y"}) == ({"password": "[REDACTED:key]", "ok": "y"}, ["key"])
    assert redact_attributes(None) == ({}, [])


def test_limits_cut_long_values_and_drop_extra_attributes():
    exp = InMemorySpanExporter()
    tracer = payments.configure(exp)
    with tracer.get_tracer("t").start_as_current_span("big") as span:
        span.set_attribute("app.request.body", "x" * 10_000)
        span.set_attribute("app.tags", ["y" * 10_000, "z"])
        for i in range(39):
            span.set_attribute(f"app.extra.{i:02d}", i)
    s = exp.get_finished_spans()[0]
    assert len(s.attributes["app.request.body"]) == 256
    assert s.attributes["app.tags"] == ("y" * 256, "z")
    assert len(s.attributes) == 32 and s.dropped_attributes == 9


def test_the_backend_still_learns_how_much_the_limits_dropped():
    """The redacted copy must carry the counts of the original, or a truncated trace looks complete."""
    exp = InMemorySpanExporter()
    links = [payments.Link(SpanContext(i + 1, i + 1, is_remote=True)) for i in range(70)]
    with payments.configure(exp).get_tracer("t").start_as_current_span("busy", links=links) as span:
        for i in range(20):
            span.add_event(f"e{i}")
    [s] = exp.get_finished_spans()
    assert (len(s.links), s.dropped_links) == (64, 6) and (len(s.events), s.dropped_events) == (16, 4)


@pytest.mark.parametrize("secret,cut_at", [(CARD, 12), ("ana.maria@shop.example", 14),
                                           ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln", 30)])
def test_a_value_is_cut_after_it_was_redacted(secret, cut_at):
    """Cut first, the end of the value would hold half a secret, and no rule knows half a secret."""
    exp = InMemorySpanExporter()
    text = "x" * (255 - cut_at) + " " + secret
    with payments.configure(exp).get_tracer("t").start_as_current_span("big") as span:
        span.set_attribute("app.request.body", text)
    [value] = exp.get_finished_spans()[0].attributes.values()
    assert secret[:cut_at] not in value and "[REDACTED" in value and len(value) <= 256


def test_the_text_of_an_error_status_is_redacted_too():
    """start_as_current_span copies the message of an escaping exception into the status."""
    exp = InMemorySpanExporter()
    with pytest.raises(ValueError):
        with payments.configure(exp).get_tracer("t").start_as_current_span("charge"):
            raise ValueError(f"card {CARD} declined for ana@shop.example")
    [span] = exp.get_finished_spans()
    assert span.status.status_code.name == "ERROR"
    assert span.status.description == "ValueError: card [REDACTED:card_number] declined for [REDACTED:email]"


def test_a_payment_authorized_while_a_settlement_runs_is_settled_by_the_next_one(traced, monkeypatch):
    client, _ = traced()
    client.post("/pay", json=PAY)
    tracer = payments._state["tracer"]

    class APaymentArrivesNow:
        def start_as_current_span(self, *args, **kwargs):
            payments._state["pending"].append("the late payment")
            return tracer.start_as_current_span(*args, **kwargs)

    monkeypatch.setitem(payments._state, "tracer", APaymentArrivesNow())
    assert client.post("/settle").json() == {"settled": 1}
    assert payments._state["pending"] == ["the late payment"]


def test_redacting_exporter_shutdown_and_health(traced):
    client, exp = traced()
    assert client.get("/healthz").json() == {"status": "ok"}
    payments._state["exporter"].shutdown()
    assert payments.card_brand("5100") == "mastercard" and payments.card_brand("9") == "other"
    provider = payments.configure(InMemorySpanExporter(), batch=True)
    provider.shutdown()
