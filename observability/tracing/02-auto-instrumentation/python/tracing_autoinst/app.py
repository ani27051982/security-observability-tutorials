"""An orders service with no OpenTelemetry code in it: auto-instrumentation adds every span.

Author: Animesh Kumar Dubey

``GET /orders/{order_id}`` calls ``GET /inventory/{sku}`` over HTTP (on the same process here, a
separate service in real life). Started under ``opentelemetry-instrument`` the trace is:

    GET /orders/{order_id} [SERVER]
      GET [CLIENT]                        httpx
        GET /inventory/{sku} [SERVER]

Run it: ``INVENTORY_URL=http://127.0.0.1:8000 opentelemetry-instrument uvicorn tracing_autoinst.app:app``.
"""

from __future__ import annotations

import os

import httpx
from fastapi import FastAPI, HTTPException, Request

STOCK = {"A1": 12, "B2": 0}
ORDERS = {7: "A1", 8: "B2"}


def create_app(client: httpx.AsyncClient | None = None) -> FastAPI:
    app = FastAPI(title="tracing-autoinst orders")
    app.state.client = client

    def inventory(request: Request) -> httpx.AsyncClient:
        if request.app.state.client is None:
            request.app.state.client = httpx.AsyncClient(base_url=os.environ.get("INVENTORY_URL", "http://127.0.0.1:8000"))
        return request.app.state.client

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/inventory/{sku}")
    async def stock(sku: str) -> dict:
        if sku not in STOCK:
            raise HTTPException(404, "unknown sku")
        return {"sku": sku, "available": STOCK[sku]}

    @app.get("/orders/{order_id}")
    async def order(order_id: int, request: Request) -> dict:
        sku = ORDERS.get(order_id)
        if sku is None:
            raise HTTPException(404, "unknown order")
        r = await inventory(request).get(f"/inventory/{sku}")
        r.raise_for_status()
        return {"order": order_id, "sku": sku, "in_stock": r.json()["available"] > 0}

    return app


app = create_app()
