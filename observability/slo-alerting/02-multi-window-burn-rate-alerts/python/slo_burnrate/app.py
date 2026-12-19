"""The orders service with an error-ratio knob, plus the generated rules and the simulator over HTTP.

Author: Animesh Kumar Dubey

* ``GET /orders/{id}``    demo traffic; ``PUT /fault {"error_ratio": 0.02}`` makes exactly 2% fail
* ``GET /metrics``        ``orders_requests_total{outcome}``: what the rules read
* ``GET /rules?scale=60`` the generated rules (scale 60: windows divided by 60, for tests)
* ``GET /detection?burn_rate=20`` when each alert would fire at a constant burn rate

Run: ``uvicorn slo_burnrate.app:app`` from the lesson's ``python/`` folder.
"""

from __future__ import annotations

import math
import os
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, generate_latest
from pydantic import BaseModel, Field

from .rules import render
from .simulate import detection_table
from .spec import Spec, load

SPEC_FILE = Path(os.environ.get("SLO_SPEC", Path(__file__).resolve().parents[2] / "slo-spec.yaml"))


class Fault(BaseModel):
    error_ratio: float = Field(ge=0.0, le=1.0)


def create_app(spec: Spec | None = None) -> FastAPI:
    spec = spec or load(SPEC_FILE)
    registry = CollectorRegistry()
    requests = Counter("orders_requests", "Order API answers by outcome.", ["outcome"], registry=registry)
    for outcome in ("ok", "error"):
        requests.labels(outcome)
    state = {"n": 0, "ratio": 0.0}
    lock = threading.Lock()
    app = FastAPI(title="orders with a burn-rate knob")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.put("/fault")
    def set_fault(f: Fault):
        with lock:
            state["ratio"], state["n"] = f.error_ratio, 0
        return {"error_ratio": f.error_ratio}

    @app.get("/orders/{order_id}")
    def get_order(order_id: int):
        with lock:
            state["n"] += 1
            n, ratio = state["n"], state["ratio"]
        # Exactly ratio x n failures after n requests, spread evenly (no randomness in tests).
        if math.floor(n * ratio) > math.floor((n - 1) * ratio):
            requests.labels("error").inc()
            return JSONResponse({"error": "injected failure"}, status_code=503)
        requests.labels("ok").inc()
        return {"id": order_id, "status": "shipped"}

    @app.get("/metrics")
    def metrics():
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    @app.get("/rules", response_class=PlainTextResponse)
    def rules(scale: int = Query(1, ge=1, le=3600)):
        try:
            return render(spec, scale)
        except ValueError as e:
            raise HTTPException(422, str(e))

    @app.get("/detection")
    def detection(burn_rate: float = Query(gt=0, le=1000)):
        return detection_table(spec, [burn_rate])[0]

    return app


app = create_app()
