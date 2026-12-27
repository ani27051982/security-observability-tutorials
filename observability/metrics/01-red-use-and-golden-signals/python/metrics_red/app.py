"""Orders API instrumented with RED metrics under the names Spring Boot's Micrometer uses.

Author: Animesh Kumar Dubey

``http_server_requests_seconds`` is a histogram with ``method``, ``uri`` (the route template, never the raw
path), ``status`` and ``outcome`` (SUCCESS, REDIRECTION, CLIENT_ERROR, SERVER_ERROR), like Micrometer's
``http.server.requests``. Prometheus can therefore scrape this app and the Java one with the same queries.

* ``GET /orders/{order_id}`` borrows a pool connection for ``work_ms`` (the slow, successful path);
* ``POST /orders/{order_id}/pay?fail=true`` fails fast with a 500 (the cheap error path), ``?crash=true`` with an
  exception nobody handles, which has to be counted too;
* ``GET /metrics`` is the Prometheus exposition.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Protocol

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Histogram, disable_created_metrics, generate_latest

from .pool import ConnectionPool, PoolTimeout

# *_created series double the series count and Micrometer has none: off, so both apps expose the same set.
disable_created_metrics()
BUCKETS = (0.005, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0)  # the same SLO buckets the Java app configures


class Clock(Protocol):
    def now(self) -> float: ...
    def sleep(self, seconds: float) -> None: ...


class RealClock:
    def now(self) -> float:
        return time.perf_counter()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def outcome(status: int) -> str:
    if status >= 500:
        return "SERVER_ERROR"
    if status >= 400:
        return "CLIENT_ERROR"
    if status >= 300:
        return "REDIRECTION"  # fast and without any work: counted as a success it would flatter the latency
    return "SUCCESS" if status >= 200 else "INFORMATIONAL"


def create_app(registry: CollectorRegistry | None = None, clock: Clock | None = None, pool_size: int = 4,
               pool_timeout_s: float = 0.5, work_ms: float = 200, fail_ms: float = 5) -> FastAPI:
    registry = registry or CollectorRegistry()
    clock = clock or RealClock()
    app = FastAPI(title="orders (RED and USE)")
    app.state.registry = registry
    requests = Histogram("http_server_requests_seconds", "HTTP server requests",
                         ["method", "uri", "status", "outcome"], buckets=BUCKETS, registry=registry)
    pool = app.state.pool = ConnectionPool(pool_size, pool_timeout_s, registry)

    @app.middleware("http")
    async def red(request: Request, call_next):
        start, status = clock.now(), 500  # a crash or a cancelled request has no response: the server answers 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:  # not after the call: an exception would skip it, and the worst failures would be missing
            route = request.scope.get("route")
            uri = route.path if route is not None else "UNKNOWN"  # 404s share one series, never the raw path
            if uri != "/metrics":
                requests.labels(request.method, uri, str(status), outcome(status)).observe(clock.now() - start)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/orders")
    def list_orders() -> dict:
        return {"orders": []}

    @app.get("/orders/{order_id}")
    def get_order(order_id: str):
        try:
            with pool.connection():
                clock.sleep(work_ms / 1000)
        except PoolTimeout:
            return JSONResponse({"error": "pool exhausted"}, status_code=503)
        return {"order_id": order_id}

    @app.post("/orders/{order_id}/pay")
    def pay(order_id: str, fail: bool = False, crash: bool = False) -> dict:
        if fail or crash:
            clock.sleep(fail_ms / 1000)
        if crash:
            raise RuntimeError("payment client crashed")
        if fail:
            raise HTTPException(status_code=500, detail="payment provider error")
        return {"order_id": order_id, "paid": True}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    return app


# Metrics are the signal here; uvicorn's per-request access lines would only fill the output.
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
app = create_app(work_ms=float(os.environ.get("WORK_MS", "20")), pool_size=int(os.environ.get("POOL_SIZE", "4")))
