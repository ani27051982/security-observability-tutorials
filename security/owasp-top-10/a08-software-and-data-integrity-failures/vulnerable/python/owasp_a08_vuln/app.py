"""A shop service that trusts bytes because of where they came from, not because they were verified.

Author: Animesh Kumar Dubey

Deliberately vulnerable: binds to 127.0.0.1 and only runs inside the tests.

1. The ``prefs`` cookie is a base64 pickle. ``pickle.loads`` calls whatever ``__reduce__`` names,
   so a crafted cookie runs code in the server process (insecure deserialization).
2. ``POST /webhooks/payment`` marks an order paid because the JSON says so: anyone who can reach
   the URL can "pay" (no signature, no timestamp, no replay check).
"""

from __future__ import annotations

import base64
import pickle

from fastapi import Cookie, FastAPI, HTTPException, Request, Response


def create_app() -> FastAPI:
    app = FastAPI(title="A08 shop (vulnerable)")
    orders = {1: {"id": 1, "total": 4999, "status": "unpaid"}, 2: {"id": 2, "total": 120, "status": "unpaid"}}
    app.state.orders = orders

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/prefs")
    async def save_prefs(request: Request, response: Response) -> dict:
        prefs = await request.json()
        response.set_cookie("prefs", base64.b64encode(pickle.dumps(prefs)).decode())
        return prefs

    @app.get("/prefs")
    def read_prefs(prefs: str | None = Cookie(None)) -> dict:
        if not prefs:
            return {}
        return pickle.loads(base64.b64decode(prefs))  # runs the cookie's __reduce__ before we see a dict

    @app.post("/webhooks/payment")
    async def payment_webhook(request: Request) -> dict:
        event = await request.json()  # who sent this? nobody checks
        order = orders.get(event.get("order_id"))
        if order is None:
            raise HTTPException(404, "unknown order")
        order["status"] = event.get("status", order["status"])
        return {"received": event.get("id")}

    @app.get("/orders/{order_id}")
    def get_order(order_id: int) -> dict:
        if order_id not in orders:
            raise HTTPException(404, "unknown order")
        return orders[order_id]

    return app


app = create_app()
