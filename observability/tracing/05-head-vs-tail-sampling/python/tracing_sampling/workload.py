"""A reproducible workload: N checkout requests, 1% failing, 2% slow, emitted as real OpenTelemetry spans.

Author: Animesh Kumar Dubey

Each request is one trace of three spans (``GET /checkout`` SERVER, ``SELECT orders`` CLIENT,
``POST payments`` CLIENT). Timestamps are set explicitly, so a "slow" request takes 600 to
2000 ms without the test sleeping, and the trace ids come from a seeded generator, so a
ratio sampler keeps exactly the same traces on every run.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from opentelemetry import trace
from opentelemetry.sdk.trace.id_generator import IdGenerator
from opentelemetry.trace import SpanKind, Status, StatusCode

KINDS = ("ok", "error", "slow")
BASE_NS = 1_800_000_000_000_000_000  # a fixed wall-clock start, so durations are exact


class SeededIds(IdGenerator):
    """Random ids from a seeded generator (never use this in production: ids must be unpredictable)."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)

    def generate_span_id(self) -> int:
        return self.rng.getrandbits(64) or 1

    def generate_trace_id(self) -> int:
        return self.rng.getrandbits(128) or 1

    def is_trace_id_random(self) -> bool:
        return True


@dataclass(frozen=True)
class Request:
    index: int
    kind: str
    duration_ms: int


def workload(n: int, seed: int = 7, error_rate: float = 0.01, slow_rate: float = 0.02) -> list[Request]:
    rng = random.Random(seed)
    out = []
    for i in range(n):
        r = rng.random()
        kind = "error" if r < error_rate else "slow" if r < error_rate + slow_rate else "ok"
        duration = rng.randint(600, 2000) if kind == "slow" else rng.randint(20, 120)
        out.append(Request(i, kind, duration))
    return out


def emit(tracer: trace.Tracer, req: Request, context=None) -> None:
    """One request as one trace; ``context`` lets a test hand in a remote parent."""
    start = BASE_NS + req.index * 1_000_000
    end = start + req.duration_ms * 1_000_000
    root = tracer.start_span("GET /checkout", context=context, kind=SpanKind.SERVER, start_time=start,
                             attributes={"http.route": "/checkout", "app.request.kind": req.kind})
    ctx = trace.set_span_in_context(root)
    db = tracer.start_span("SELECT orders", context=ctx, kind=SpanKind.CLIENT, start_time=start + 1_000_000)
    db.end(end_time=start + 5_000_000)
    pay = tracer.start_span("POST payments", context=ctx, kind=SpanKind.CLIENT, start_time=start + 6_000_000)
    if req.kind == "error":
        pay.set_status(Status(StatusCode.ERROR, "payments returned 503"))
        root.set_status(Status(StatusCode.ERROR))
    pay.end(end_time=end - 1_000_000)
    root.end(end_time=end)
