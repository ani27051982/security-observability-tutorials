"""Orders (the edge) calls payments over HTTP and publishes ``orders.created`` to Kafka; a consumer processes it.

Author: Animesh Kumar Dubey

One request, three hops, one trace:

    POST /orders [SERVER]                         new root (edge), link to the caller's trace
      POST [CLIENT] -> POST /payments/charge [SERVER]    traceparent + baggage in HTTP headers
      orders.created publish [PRODUCER]
        orders.created process [CONSUMER]         traceparent + baggage in Kafka record headers

``/naive/orders`` is the same endpoint without the edge policy: it continues whatever trace the
client sent and keeps the client's baggage, which is how ``app.tenant.id=acme-admin`` reaches
payments. The tests run the attack against both.

Run it: ``PAYMENTS_URL=http://127.0.0.1:8000 KAFKA_BOOTSTRAP=127.0.0.1:9092 uvicorn tracing_propagation.services:app``.
"""

from __future__ import annotations

import json
import os

import httpx
from fastapi import FastAPI, Request
from opentelemetry import baggage, trace
from opentelemetry.context import Context, attach, detach
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import SpanKind

from .bus import InMemoryBus, Record
from .carriers import HTTP_GET, KAFKA_GET, KAFKA_SET, PROPAGATOR
from .edge import inbound_context, outbound_headers

TOPIC = "orders.created"
TENANT = "app.tenant.id"
_state: dict = {}


def configure(exporter: SpanExporter, bus=None, client: httpx.AsyncClient | None = None,
              batch: bool = False) -> TracerProvider:
    provider = TracerProvider(resource=Resource.create({"service.name": "orders"}))
    provider.add_span_processor(BatchSpanProcessor(exporter, schedule_delay_millis=200) if batch
                                else SimpleSpanProcessor(exporter))
    _state.update(tracer=provider.get_tracer("tracing_propagation"), bus=bus or InMemoryBus(), client=client)
    return provider


def _tracer() -> trace.Tracer:
    return _state["tracer"]


def _client() -> httpx.AsyncClient:
    if _state.get("client") is None:
        _state["client"] = httpx.AsyncClient(base_url=os.environ.get("PAYMENTS_URL", "http://127.0.0.1:8000"))
    return _state["client"]


app = FastAPI(title="tracing-propagation orders and payments")


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


async def _place_order(request: Request, trusted: bool) -> dict:
    parent, links = inbound_context(request.headers, trusted=trusted)
    authenticated = request.headers.get("x-authenticated-tenant", "anonymous")  # set by the API gateway
    if baggage.get_baggage(TENANT, parent) is None:
        parent = baggage.set_baggage(TENANT, authenticated, parent)
    token = attach(parent)  # make it current, so the baggage rides along with every inject below
    try:
        return await _handle(links)
    finally:
        detach(token)


async def _handle(links) -> dict:
    with _tracer().start_as_current_span("POST /orders", kind=SpanKind.SERVER, links=links,
                                         attributes={"http.request.method": "POST", "http.route": "/orders"}) as span:
        url = str(_client().base_url) + "/payments/charge"
        with _tracer().start_as_current_span("POST", kind=SpanKind.CLIENT,
                                             attributes={"http.request.method": "POST", "url.full": url}):
            r = await _client().post("/payments/charge", headers=outbound_headers(url), json={"cents": 1200})
        record = Record(TOPIC, key=b"order-1", value=json.dumps({"order": 1}).encode())
        with _tracer().start_as_current_span(f"{TOPIC} publish", kind=SpanKind.PRODUCER, attributes={
                "messaging.system": "kafka", "messaging.operation.type": "send",
                "messaging.destination.name": TOPIC}):
            PROPAGATOR.inject(record.headers, setter=KAFKA_SET)
            _state["bus"].publish(record)
        ctx = span.get_span_context()
        return {"trace_id": format(ctx.trace_id, "032x"), "payments_saw_tenant": r.json()["tenant"],
                "sampled": ctx.trace_flags.sampled}


@app.post("/orders")
async def orders(request: Request) -> dict:
    return await _place_order(request, trusted=False)


@app.post("/naive/orders")
async def naive_orders(request: Request) -> dict:
    return await _place_order(request, trusted=True)


@app.post("/payments/charge")
async def charge(request: Request) -> dict:
    parent = PROPAGATOR.extract(request.headers, getter=HTTP_GET)
    with _tracer().start_as_current_span("POST /payments/charge", context=parent, kind=SpanKind.SERVER,
                                         attributes={"http.request.method": "POST", "http.route": "/payments/charge"}):
        return {"tenant": baggage.get_baggage(TENANT, parent)}


def consume(record: Record) -> dict:
    """Process one ``orders.created`` record inside a CONSUMER span continued from its headers."""
    parent: Context = PROPAGATOR.extract(record.headers, getter=KAFKA_GET)
    with _tracer().start_as_current_span(f"{record.topic} process", context=parent, kind=SpanKind.CONSUMER,
                                         attributes={"messaging.system": "kafka", "messaging.operation.type": "process",
                                                     "messaging.destination.name": record.topic}) as span:
        return {"trace_id": format(span.get_span_context().trace_id, "032x"),
                "tenant": baggage.get_baggage(TENANT, parent)}


if os.environ.get("TRACING_OTLP_ENDPOINT"):
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    from .bus import KafkaBus

    configure(OTLPSpanExporter(endpoint=os.environ["TRACING_OTLP_ENDPOINT"] + "/v1/traces"),
              bus=KafkaBus(os.environ["KAFKA_BOOTSTRAP"]) if os.environ.get("KAFKA_BOOTSTRAP") else None, batch=True)
