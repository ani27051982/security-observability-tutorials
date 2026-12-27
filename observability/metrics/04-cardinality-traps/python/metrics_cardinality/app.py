"""The same API instrumented twice: with unbounded labels (``MODE=naive``) and with bounded ones (``MODE=fixed``).

Author: Animesh Kumar Dubey

Every distinct combination of label values is a time series, and a histogram multiplies that by its bucket
count plus two (``_sum``, ``_count``). The naive version labels by the raw path and the user id, so every
user and every order creates new series. The fixed version labels by the route template and the status class,
and passes the one label that is legitimately open-ended (the tenant) through a ``CardinalityGuard``.
"""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI, Request
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Histogram, disable_created_metrics, generate_latest

disable_created_metrics()
BUCKETS = (0.01, 0.05, 0.1, 0.5, 1.0)
OVERFLOW = "__other__"


class CardinalityGuard:
    """Allows at most ``limit`` distinct values of a label; the rest are reported as ``__other__``."""

    def __init__(self, limit: int):
        self.limit, self.seen = limit, set()
        self.overflowed = 0

    def __call__(self, value: str) -> str:
        if value in self.seen:
            return value
        if len(self.seen) < self.limit:
            self.seen.add(value)
            return value
        self.overflowed += 1
        return OVERFLOW


def status_class(status: int) -> str:
    return f"{status // 100}xx"


def create_app(mode: str = "fixed", registry: CollectorRegistry | None = None, tenant_limit: int = 20) -> FastAPI:
    if mode not in ("naive", "fixed"):
        raise ValueError("mode is naive or fixed")
    registry = registry or CollectorRegistry()
    app = FastAPI(title=f"orders ({mode} labels)")
    app.state.registry = registry
    if mode == "naive":
        latency = Histogram("http_requests_seconds", "Request latency", ["path", "user_id", "status"],
                            buckets=BUCKETS, registry=registry)
    else:
        latency = Histogram("http_requests_seconds", "Request latency", ["route", "status_class", "tenant"],
                            buckets=BUCKETS, registry=registry)
    guard = app.state.guard = CardinalityGuard(tenant_limit)

    def record(path: str, route: str, user: str, tenant: str, status: int, seconds: float = 0.02) -> None:
        """The only difference between the two versions: which values become labels."""
        if mode == "naive":
            latency.labels(path, user, str(status)).observe(seconds)
        else:
            latency.labels(route, status_class(status), guard(tenant)).observe(seconds)

    app.state.record = record

    @app.middleware("http")
    async def measure(request: Request, call_next):
        status = 500  # what the client gets when the handler crashes and there is no response to read it from
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            if request.url.path not in ("/metrics", "/healthz"):
                route = request.scope.get("route")
                record(request.url.path, route.path if route else "UNKNOWN", request.headers.get("x-user-id", ""),
                       request.headers.get("x-tenant", "none"), status)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/users/{user_id}/orders/{order_id}")
    def order(user_id: str, order_id: str) -> dict:
        return {"user_id": user_id, "order_id": order_id}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    return app


def series_count(registry: CollectorRegistry) -> int:
    """Every sample line of the exposition is one time series in Prometheus."""
    return sum(len(metric.samples) for metric in registry.collect())


logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
app = create_app(os.environ.get("MODE", "fixed"))
