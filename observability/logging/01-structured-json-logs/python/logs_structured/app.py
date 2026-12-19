"""Orders API that logs events, not sentences.

Author: Animesh Kumar Dubey

``POST /orders`` logs ``order.created`` with ``order_id``, ``sku``, ``qty`` and ``customer`` as fields.
``GET /orders/{order_id}/fail`` raises inside the handler; the error is logged once, with the
traceback in a single ``exception`` field, and the client gets a 500 with a request id to quote.
Run it with ``LOG_FORMAT=text`` to see the same events as plain text lines.
"""

from __future__ import annotations

import itertools
import logging
import os
import uuid

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .logconfig import configure

log = structlog.get_logger("orders")


class Order(BaseModel):
    sku: str
    qty: int
    customer: str


def create_app() -> FastAPI:
    app = FastAPI(title="orders (structured logs)")
    ids = itertools.count(1)

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id, method=request.method, path=request.url.path)
        try:
            response = await call_next(request)
        except Exception:
            log.exception("request.failed")
            response = JSONResponse({"error": "internal", "request_id": request_id}, status_code=500)
        response.headers["x-request-id"] = request_id
        log.info("request.completed", status=response.status_code)
        return response

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/orders", status_code=201)
    def create_order(order: Order) -> dict:
        order_id = f"o-{next(ids)}"
        log.info("order.created", order_id=order_id, sku=order.sku, qty=order.qty, customer=order.customer)
        return {"order_id": order_id}

    @app.get("/orders/{order_id}/fail")
    def fail(order_id: str) -> dict:
        raise RuntimeError(f"payment provider timed out for {order_id}")

    return app


_log_file = os.environ.get("LOG_FILE")  # integration tests read the real process's output from here
configure(open(_log_file, "a", buffering=1, encoding="utf-8") if _log_file else None,
          fmt=os.environ.get("LOG_FORMAT", "json"), level=os.environ.get("LOG_LEVEL", "INFO"))
logging.getLogger("orders.boot").info("orders app configured")
app = create_app()
