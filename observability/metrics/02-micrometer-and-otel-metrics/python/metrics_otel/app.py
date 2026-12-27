"""checkout-otel: records its metrics through the OpenTelemetry API and pushes them over OTLP.

Author: Animesh Kumar Dubey

``OTLP_METRICS_ENDPOINT`` (for example ``http://127.0.0.1:9090/api/v1/otlp/v1/metrics``) turns on the push,
``OTLP_DELTA=1`` asks for delta temporality, ``SERVICE_NAME`` names the resource (Prometheus's ``job``).
"""

from __future__ import annotations

import logging
import os
import time

from fastapi import FastAPI, Request
from opentelemetry.sdk.metrics import MeterProvider
from starlette.requests import ClientDisconnect

from .telemetry import instruments, make_provider


def create_app(provider: MeterProvider) -> FastAPI:
    app = FastAPI(title="checkout-otel")
    inst = instruments(provider.get_meter("checkout"))
    app.state.provider = provider

    @app.middleware("http")
    async def measure(request: Request, call_next):
        start, result = time.perf_counter(), {}
        try:
            response = await call_next(request)
            result = {"http.response.status_code": response.status_code}
            return response
        except ClientDisconnect as e:  # the caller hung up: no status was sent, and it is not our error
            result = {"error.type": type(e).__name__}
            raise
        except BaseException as e:  # a crash or a cancelled request: the server answers 500
            result = {"http.response.status_code": 500, "error.type": type(e).__name__}
            raise
        finally:
            route = request.scope.get("route")
            inst.duration.record(time.perf_counter() - start, {
                "http.request.method": request.method, "http.route": route.path if route else "UNKNOWN", **result})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/checkout")
    async def checkout(request: Request, items: int = 1) -> dict:
        inst.in_flight.add(1)
        try:
            inst.network.add(len(await request.body()) + 200)  # raises if the client hangs up while sending
            inst.queue_depth[0] = min(100, inst.queue_depth[0] + items)
            inst.placed.add(1, {"payment.method": "card"})
        finally:
            inst.in_flight.add(-1)  # or the gauge counts this order as in flight until the next restart
        return {"placed": True}

    return app


# Metrics are the signal here; uvicorn's per-request access lines would only fill the output.
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
app = create_app(make_provider(os.environ.get("SERVICE_NAME", "checkout-otel"),
                               endpoint=os.environ.get("OTLP_METRICS_ENDPOINT"),
                               interval_ms=int(os.environ.get("OTLP_INTERVAL_MS", "1000")),
                               delta=os.environ.get("OTLP_DELTA") == "1"))
