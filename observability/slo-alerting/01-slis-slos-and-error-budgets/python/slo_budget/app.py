"""The orders service with its SLIs counted twice: in Prometheus counters and in minute buckets.

Author: Animesh Kumar Dubey

* ``GET /orders/{id}``      demo traffic; ``FAULT_ERROR_EVERY=N`` makes every Nth answer a 500
* ``GET /metrics``          Prometheus counters and a latency histogram (the recording rules use them)
* ``GET /v1/budget/live``   the budget report from this process's own minute buckets
* ``POST /v1/budget``       the budget report and policy decision for posted request data
* ``GET /v1/policy``        the parsed policy

Run: ``uvicorn slo_budget.app:app`` from the lesson's ``python/`` folder.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request as HttpRequest
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from .budget import Window, report
from .model import Request, to_buckets
from .policy import Policy, load

POLICY_FILE = Path(os.environ.get("BUDGET_POLICY", Path(__file__).resolve().parents[2] / "budget-policy.yaml"))


class RequestIn(BaseModel):
    ts: float
    status: int = Field(ge=100, le=599)
    latency_ms: float = Field(ge=0)
    path: str = "/orders"


class BudgetQuery(BaseModel):
    slo: str = "orders-availability"
    requests: list[RequestIn] = Field(max_length=200_000)
    at: float | None = None          # evaluate at this time (default: the newest request)


def create_app(policy: Policy | None = None, error_every: int | None = None) -> FastAPI:
    policy = policy or load(POLICY_FILE)
    if error_every is None:
        error_every = int(os.environ.get("FAULT_ERROR_EVERY", "0"))
    latency_slo = next(s for s in policy.slos if s.kind == "latency")
    registry = CollectorRegistry()
    requests_total = Counter("orders_requests", "Order API answers by outcome (ok or error = 5xx).",
                             ["outcome"], registry=registry)
    duration = Histogram("orders_request_duration_seconds", "Order API latency by outcome.", ["outcome"],
                         buckets=(0.05, 0.1, latency_slo.threshold_ms / 1000, 0.5, 1.0, 2.5), registry=registry)
    for outcome in ("ok", "error"):          # export both series at 0, so ratios exist from the first scrape
        requests_total.labels(outcome)
        duration.labels(outcome)
    seen: list[Request] = []
    lock = threading.Lock()
    counter = {"n": 0}

    app = FastAPI(title="orders with SLIs")
    app.state.policy, app.state.seen = policy, seen

    @app.middleware("http")
    async def record(request: HttpRequest, call_next):
        start, status = time.perf_counter(), 500  # a crash has no response to read: the user gets a 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:  # crashes spend the budget too
            elapsed = time.perf_counter() - start
            if request.url.path.startswith("/orders"):  # probes, scrapes and budget queries are not user traffic
                with lock:
                    seen.append(Request(time.time(), status, elapsed * 1000, request.url.path))
                outcome = "error" if status >= 500 else "ok"
                requests_total.labels(outcome).inc()
                duration.labels(outcome).observe(elapsed)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/orders/{order_id}")
    def get_order(order_id: int):
        with lock:
            counter["n"] += 1
            n = counter["n"]
        if error_every and n % error_every == 0:
            return JSONResponse({"error": "injected failure"}, status_code=500)
        return {"id": order_id, "status": "shipped"}

    @app.get("/metrics")
    def metrics():
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    def evaluate(slo_name: str, reqs: list[Request], at: float | None) -> dict:
        try:
            slo = policy.slo(slo_name)
        except KeyError:
            raise HTTPException(404, f"unknown SLO {slo_name}")
        buckets = to_buckets(reqs, latency_slo.threshold_ms)
        if not buckets:
            raise HTTPException(422, "no valid requests")
        at_minute = int(at // 60) if at is not None else buckets[-1].minute
        rep = report(slo, Window.of(slo, buckets), at_minute)
        rule = policy.decide(rep)
        return {**rep, "decision": rule.decision, "action": rule.action}

    @app.get("/v1/budget/live")
    def live(slo: str = "orders-availability"):
        with lock:
            reqs = list(seen)
        return evaluate(slo, reqs, None)

    @app.post("/v1/budget")
    def budget(q: BudgetQuery):
        reqs = [Request(r.ts, r.status, r.latency_ms, r.path) for r in q.requests]
        return evaluate(q.slo, reqs, q.at)

    @app.get("/v1/policy")
    def show_policy():
        return {"slos": [s.__dict__ for s in policy.slos],
                "rules": [{"decision": r.decision, "when": r.when, "action": r.action} for r in policy.rules]}

    return app


app = create_app()
