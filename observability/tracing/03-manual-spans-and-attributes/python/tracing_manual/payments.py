"""A payments endpoint traced by hand: attributes, events, recorded exceptions, status, links and limits.

Author: Animesh Kumar Dubey

``POST /pay``      one trace: ``POST /pay`` [SERVER] -> ``payment.authorize`` -> ``POST`` [CLIENT, gateway]
``POST /settle``   a *new* trace whose ``settlement.batch`` span links to every payment it settles

Cards that end in 0005 make the simulated gateway time out (the exception is recorded on the
span and the status is ERROR with a description). ``PAYMENTS_DEBUG_BODY=1`` turns on the kind of
debug attribute that leaks card numbers into the tracing backend; the tests show the leak and the fix.
"""

from __future__ import annotations

import json
import os
import threading

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import SpanLimits, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import Link, SpanContext, SpanKind, Status, StatusCode, Tracer

from .redact import RedactingExporter

# A 10 KB attribute costs 10 KB in every backend that stores it; cap count and length. The SDK has a length limit too
# (max_span_attribute_length), but it cuts before any exporter runs: RedactingExporter cuts after it has redacted.
LIMITS = SpanLimits(max_span_attributes=32, max_events=16, max_links=64)
MAX_VALUE_LENGTH = 256
_state: dict = {}
_pending_lock = threading.Lock()  # FastAPI runs these handlers in a thread pool


class GatewayTimeout(Exception):
    pass


def configure(exporter: SpanExporter, redact: bool = True, batch: bool = False) -> TracerProvider:
    if redact:
        exporter = RedactingExporter(exporter, MAX_VALUE_LENGTH)
    provider = TracerProvider(resource=Resource.create({"service.name": "payments"}), span_limits=LIMITS)
    provider.add_span_processor(BatchSpanProcessor(exporter, schedule_delay_millis=200) if batch
                                else SimpleSpanProcessor(exporter))
    _state.update(tracer=provider.get_tracer("tracing_manual.payments", "2.0.0"), exporter=exporter, pending=[])
    return provider


def _tracer() -> Tracer:
    return _state["tracer"]


def card_brand(card: str) -> str:
    return {"4": "visa", "5": "mastercard", "3": "amex"}.get(card[:1], "other")


def fraud_score(amount_cents: int, email: str) -> float:
    score = min(amount_cents / 100_000, 0.9)
    return round(score + (0.1 if email.endswith(".test") else 0.0), 2)


def gateway(card: str) -> str:
    if card.endswith("0005"):
        raise GatewayTimeout("acquirer did not answer in 3000 ms")
    return "auth-" + card[-4:]


app = FastAPI(title="tracing-manual payments")


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/pay")
def pay(body: dict) -> JSONResponse:
    card = str(body.get("card_number", "")).replace(" ", "")
    amount = int(body.get("amount_cents", 0))
    with _tracer().start_as_current_span("POST /pay", kind=SpanKind.SERVER,
                                         attributes={"http.request.method": "POST", "http.route": "/pay"}) as server:
        code, result = _authorize(card, amount, str(body.get("currency", "EUR")), str(body.get("email", "")), body)
        server.set_attribute("http.response.status_code", code)
        if code >= 500:
            server.set_status(Status(StatusCode.ERROR))
        return JSONResponse(result, status_code=code)


def _authorize(card: str, amount: int, currency: str, email: str, body: dict) -> tuple[int, dict]:
    with _tracer().start_as_current_span("payment.authorize", record_exception=False,
                                         set_status_on_exception=False) as span:
        span.set_attributes({"app.payment.amount_cents": amount, "app.payment.currency": currency,
                             "app.card.brand": card_brand(card), "app.card.last4": card[-4:]})
        if os.environ.get("PAYMENTS_DEBUG_BODY") == "1":
            span.set_attribute("app.request.body", json.dumps(body))  # the leak the redactor exists for
        score = fraud_score(amount, email)
        span.add_event("fraud.checked", {"app.fraud.score": score, "app.customer.email": email})
        if score >= 0.8:
            span.set_attribute("app.payment.outcome", "blocked")  # a business outcome, not an error
            return 402, {"status": "blocked"}
        try:
            # record_exception=False: we record it ourselves below; the default would add a second event.
            with _tracer().start_as_current_span("POST", kind=SpanKind.CLIENT, record_exception=False, attributes={
                    "http.request.method": "POST", "server.address": "acquirer.example", "server.port": 443}) as client:
                try:
                    auth = gateway(card)
                except GatewayTimeout as exc:
                    client.record_exception(exc)
                    client.set_status(Status(StatusCode.ERROR, "gateway timeout"))
                    client.set_attribute("error.type", "GatewayTimeout")
                    raise
        except GatewayTimeout:
            span.set_status(Status(StatusCode.ERROR, "authorization failed"))
            span.set_attribute("app.payment.outcome", "error")
            return 504, {"status": "gateway timeout"}
        span.set_attribute("app.payment.outcome", "authorized")
        with _pending_lock:
            _state["pending"].append(span.get_span_context())
        return 201, {"status": "authorized", "auth": auth}


@app.post("/settle")
def settle() -> dict:
    with _pending_lock:  # take the list first: a payment that arrives from here on belongs to the next settlement
        pending: list[SpanContext] = _state["pending"]
        _state["pending"] = []
    links = [Link(ctx, {"app.link.reason": "settles"}) for ctx in pending]
    with _tracer().start_as_current_span("settlement.batch", kind=SpanKind.CONSUMER, links=links,
                                         attributes={"app.settlement.count": len(pending)}):
        return {"settled": len(pending)}


if os.environ.get("TRACING_OTLP_ENDPOINT"):
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    configure(OTLPSpanExporter(endpoint=os.environ["TRACING_OTLP_ENDPOINT"] + "/v1/traces"),
              redact=os.environ.get("PAYMENTS_REDACT", "1") == "1", batch=True)
