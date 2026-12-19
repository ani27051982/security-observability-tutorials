"""One instance of the fleet: a latency histogram with exemplars, served as OpenMetrics.

Author: Animesh Kumar Dubey

``PROFILE=healthy`` or ``PROFILE=degraded`` picks the latency distribution of ``fleet()``. ``GET /work`` draws
one latency from it (simulated: nothing sleeps, the histogram is what is being taught), observes it with the
request's trace id as an exemplar, and remembers the raw value so the tests can compute the exact quantile.
Prometheus asks for OpenMetrics (``Accept: application/openmetrics-text``), the only text format that
carries exemplars.
"""

from __future__ import annotations

import math
import logging
import os
import random
import secrets

from fastapi import FastAPI, Request
from fastapi.responses import Response
from prometheus_client import CollectorRegistry, Histogram, disable_created_metrics
from prometheus_client.exposition import choose_encoder

from .quantiles import SLO_BUCKETS

disable_created_metrics()
PROFILES = {"healthy": (0.04, 0.5), "degraded": (0.3, 0.6)}


def create_app(profile: str = "healthy", seed: int | None = None) -> FastAPI:
    median, sigma = PROFILES[profile]
    rnd = random.Random(seed)
    registry = CollectorRegistry()
    latency = Histogram("work_latency_seconds", "Simulated work latency", buckets=SLO_BUCKETS, registry=registry)
    app = FastAPI(title=f"fleet instance ({profile})")
    app.state.samples = []

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/work")
    def work() -> dict:
        value = rnd.lognormvariate(math.log(median), sigma)
        trace_id = secrets.token_hex(16)
        latency.observe(value, exemplar={"trace_id": trace_id})
        app.state.samples.append(value)
        return {"latency_seconds": value, "trace_id": trace_id}

    @app.get("/samples")
    def samples() -> dict:
        return {"samples": app.state.samples}

    @app.get("/metrics")
    def metrics(request: Request) -> Response:
        encoder, content_type = choose_encoder(request.headers.get("accept", ""))
        return Response(encoder(registry), media_type=content_type)

    return app


# Metrics are the signal here; uvicorn's per-request access lines would only fill the output.
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
app = create_app(os.environ.get("PROFILE", "healthy"))
