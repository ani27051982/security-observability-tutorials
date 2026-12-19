"""The orders API whose dependencies the SBOMs describe (apps/orders-py pins them, release by release).

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from fastapi import FastAPI

app = FastAPI(title="orders")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/orders/{order_id}")
def order(order_id: int):
    return {"id": order_id, "status": "shipped"}
