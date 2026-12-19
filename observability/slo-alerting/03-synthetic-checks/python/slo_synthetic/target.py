"""The app under test: a tiny orders API with a chaos switch the tests flip.

Author: Animesh Kumar Dubey

``PUT /chaos {"mode": "ok" | "down" | "slow" | "wrong_body" | "read_fails"}``. Synthetic traffic is
marked with ``X-Synthetic: true`` and counted apart from real traffic, so probes do not inflate
business metrics. Run: ``uvicorn slo_synthetic.target:app``.
"""

from __future__ import annotations

import itertools
import threading
import time
from typing import Literal

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field


class Chaos(BaseModel):
    mode: Literal["ok", "down", "slow", "wrong_body", "read_fails"]
    slow_ms: int = Field(1500, ge=0, le=10_000)


class OrderIn(BaseModel):
    sku: str = Field(min_length=1, max_length=32)
    quantity: int = Field(ge=1, le=100)


def create_app() -> FastAPI:
    app = FastAPI(title="orders under test")
    state = {"mode": "ok", "slow_ms": 1500}
    orders: dict[int, dict] = {}
    ids = itertools.count(1)
    lock = threading.Lock()
    counts = {"real": 0, "synthetic": 0}

    def count(synthetic: str | None) -> None:
        with lock:
            counts["synthetic" if synthetic == "true" else "real"] += 1

    @app.put("/chaos")
    def chaos(c: Chaos):
        state.update(c.model_dump())
        return state

    @app.get("/healthz")
    def healthz():
        if state["mode"] == "down":
            return JSONResponse({"status": "down"}, status_code=503)
        if state["mode"] == "wrong_body":
            return {"status": "degraded"}
        return {"status": "ok"}

    @app.post("/orders", status_code=201)
    def create(o: OrderIn, x_synthetic: str | None = Header(None)):
        count(x_synthetic)
        if state["mode"] == "down":
            return JSONResponse({"error": "unavailable"}, status_code=503)
        if state["mode"] == "slow":
            time.sleep(state["slow_ms"] / 1000)
        with lock:
            oid = next(ids)
            orders[oid] = {"id": oid, **o.model_dump()}
        return orders[oid]

    @app.get("/orders/{order_id}")
    def read(order_id: int, x_synthetic: str | None = Header(None)):
        count(x_synthetic)
        if state["mode"] == "read_fails":
            return JSONResponse({"error": "not found"}, status_code=404)
        order = orders.get(order_id)
        if order is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        return {**order, "sku": "WRONG"} if state["mode"] == "wrong_body" else order

    @app.get("/traffic")
    def traffic():
        return counts

    return app


app = create_app()
