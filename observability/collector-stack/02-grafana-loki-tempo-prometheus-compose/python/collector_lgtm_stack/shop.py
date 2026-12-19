"""A checkout service that emits a span, a latency histogram and a log line per request.

Author: Animesh Kumar Dubey

``POST /checkout?delay_ms=N`` sleeps N ms inside a child span (a stand-in for a slow dependency).
Requests over 500 ms log a WARNING with the duration. Every log record carries the trace id.

Run it: ``OTLP_ENDPOINT=http://127.0.0.1:4318 uvicorn collector_lgtm_stack.shop:app``.
"""

from __future__ import annotations

import logging
import os
import time

from fastapi import FastAPI
from opentelemetry.trace import SpanKind

from .telemetry import OtelLogHandler, Telemetry

SERVICE = "checkout"
SLOW_MS = 500
BUCKETS = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5]
log = logging.getLogger("collector_lgtm_stack.shop")
log.setLevel(logging.INFO)
log.propagate = False
_state: dict = {}


def install(t: Telemetry) -> None:
    """Wire the app to a Telemetry (tests pass in-memory exporters)."""
    for h in list(log.handlers):
        log.removeHandler(h)
    log.addHandler(OtelLogHandler(t.logger_provider))
    meter = t.meter_provider.get_meter("collector_lgtm_stack")
    _state.update(
        telemetry=t,
        tracer=t.tracer_provider.get_tracer("collector_lgtm_stack"),
        duration=meter.create_histogram("checkout.duration", unit="s", description="checkout latency",
                                        explicit_bucket_boundaries_advisory=BUCKETS),
    )


app = FastAPI(title="collector-stack checkout")


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/checkout")
def checkout(delay_ms: int = 0, customer: str = "c-1") -> dict:
    start = time.perf_counter()
    with _state["tracer"].start_as_current_span("POST /checkout", kind=SpanKind.SERVER,
                                                attributes={"http.route": "/checkout"}) as span:
        with _state["tracer"].start_as_current_span("inventory.reserve"):
            time.sleep(delay_ms / 1000)
        seconds = time.perf_counter() - start
        # Recorded inside the span: the SDK attaches the trace id to the histogram bucket as an exemplar.
        _state["duration"].record(seconds, {"http.route": "/checkout"})
        trace_id = format(span.get_span_context().trace_id, "032x")
        if seconds * 1000 > SLOW_MS:
            log.warning("slow checkout took %d ms", seconds * 1000, extra={"otel": {"app.customer.id": customer}})
        else:
            log.info("checkout done", extra={"otel": {"app.customer.id": customer}})
        return {"trace_id": trace_id, "ms": round(seconds * 1000)}


if os.environ.get("OTLP_ENDPOINT"):
    from .telemetry import otlp

    install(otlp(os.environ["OTLP_ENDPOINT"], SERVICE))
