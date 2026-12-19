"""A checkout endpoint instrumented by hand, so every span, kind and attribute is visible in the code.

Author: Animesh Kumar Dubey

``POST /checkout`` produces one trace:

    POST /checkout [SERVER]
      inventory.reserve [INTERNAL]
      SELECT orders [CLIENT]        db.system.name=postgresql
      POST [CLIENT]                 payments.internal:8443, http.response.status_code

The payment call is simulated (no network) so the lesson runs offline: a card ending in 0002 is
declined (402), one ending in 0119 hits a payments outage (503). The two show why the client
span and the server span of the same request can disagree about "error".

Run it: ``TRACING_OTLP_ENDPOINT=http://127.0.0.1:4318 uvicorn tracing_concepts.shop:app``.
"""

from __future__ import annotations

import os

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SpanExporter
from opentelemetry.trace import SpanKind, Status, Tracer

from .telemetry import http_span_status, make_provider

SERVICE, VERSION = "shop", "1.4.0"
PAYMENTS = ("payments.internal", 8443)

_state: dict[str, Tracer | TracerProvider] = {}


def configure(exporter: SpanExporter, batch: bool = False) -> TracerProvider:
    """Install a provider for this app (tests pass an InMemorySpanExporter)."""
    provider = make_provider(exporter, SERVICE, VERSION, os.environ.get("DEPLOY_ENV", "dev"), batch=batch)
    _state["provider"] = provider
    _state["tracer"] = provider.get_tracer("tracing_concepts.shop", VERSION)
    return provider


def _tracer() -> Tracer:
    return _state["tracer"]  # type: ignore[return-value]


def payment_status(card: str) -> int:
    """The simulated payments API: 0002 declined, 0119 outage, anything else approved."""
    if card.endswith("0002"):
        return 402
    if card.endswith("0119"):
        return 503
    return 201


def _charge(card: str, cents: int) -> int:
    host, port = PAYMENTS
    with _tracer().start_as_current_span("POST", kind=SpanKind.CLIENT, attributes={
        "http.request.method": "POST", "server.address": host, "server.port": port,
        "url.full": f"https://{host}:{port}/v1/charges", "app.payment.amount_cents": cents,
    }) as span:
        code = payment_status(card)
        span.set_attribute("http.response.status_code", code)
        span.set_status(Status(http_span_status(SpanKind.CLIENT, code)))
        return code


app = FastAPI(title="tracing-concepts shop")


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/checkout")
def checkout(order: dict) -> JSONResponse:
    items = order.get("items") or []
    with _tracer().start_as_current_span("POST /checkout", kind=SpanKind.SERVER, attributes={
        "http.request.method": "POST", "http.route": "/checkout", "url.path": "/checkout", "url.scheme": "http",
    }) as server:
        if not items:
            code, body = 400, {"error": "no items"}
        else:
            with _tracer().start_as_current_span("inventory.reserve", attributes={"app.items.count": len(items)}):
                pass
            with _tracer().start_as_current_span("SELECT orders", kind=SpanKind.CLIENT, attributes={
                "db.system.name": "postgresql", "db.namespace": "shop", "db.operation.name": "SELECT",
                "db.collection.name": "orders", "db.query.text": "SELECT id FROM orders WHERE customer_id = $1",
            }):
                pass
            cents = sum(int(i.get("cents", 0)) for i in items)
            paid = _charge(str(order.get("card", "")), cents)
            if paid == 201:
                code, body = 201, {"status": "paid", "cents": cents}
            elif paid == 402:
                code, body = 402, {"error": "card declined"}
            else:
                code, body = 502, {"error": "payments unavailable"}
        server.set_attribute("http.response.status_code", code)
        server.set_status(Status(http_span_status(SpanKind.SERVER, code)))
        return JSONResponse(body, status_code=code)


if os.environ.get("TRACING_OTLP_ENDPOINT"):
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    configure(OTLPSpanExporter(endpoint=os.environ["TRACING_OTLP_ENDPOINT"] + "/v1/traces"), batch=True)
