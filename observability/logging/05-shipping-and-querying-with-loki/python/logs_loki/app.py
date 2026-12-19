"""checkout-py: writes one JSON line per event to LOG_FILE (or stdout); the Collector tails the file.

Author: Animesh Kumar Dubey

``GET /checkout?customer=c-1&order_id=o-1&fail=false`` logs ``order.placed`` or ``payment.failed`` with
``order_id``, ``customer_id`` and ``trace_id`` as fields, never as part of the message. Those fields become
Loki structured metadata, not labels. ``GET /orders/{order_id}/logs?customer=c-1`` is the log-search feature
the injection test attacks: it asks Loki for one order's lines, safely (``safe=false`` for the naive query).
"""

from __future__ import annotations

import logging
import os
import secrets
import sys

import structlog
from fastapi import FastAPI

from . import logql
from .loki import Loki

SERVICE = "checkout-py"


def configure(stream=None) -> None:
    def add_service(_logger, _method, event: dict) -> dict:
        event.setdefault("service", SERVICE)
        return event

    pre = [structlog.contextvars.merge_contextvars, structlog.stdlib.add_log_level,
           structlog.processors.TimeStamper(fmt="iso", utc=True), add_service]
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=pre, processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                                           structlog.processors.JSONRenderer(sort_keys=True)]))
    structlog.configure(processors=[*pre, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
                        logger_factory=structlog.stdlib.LoggerFactory(),
                        wrapper_class=structlog.stdlib.BoundLogger, cache_logger_on_first_use=False)
    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    for noisy in ("uvicorn.access", "uvicorn.error", "uvicorn", "httpx"):  # keep the shipped file to our events
        logging.getLogger(noisy).handlers.clear()
        logging.getLogger(noisy).setLevel(logging.WARNING)


log = structlog.get_logger("checkout")


def create_app(loki_url: str | None = None) -> FastAPI:
    app = FastAPI(title=SERVICE)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/checkout")
    def checkout(customer: str, order_id: str, fail: bool = False) -> dict:
        trace_id = secrets.token_hex(16)
        fields = {"order_id": order_id, "customer_id": customer, "trace_id": trace_id}
        if fail:
            log.error("payment.failed", reason="card_declined", **fields)
        else:
            log.info("order.placed", amount_cents=4999, **fields)
        return {"order_id": order_id, "trace_id": trace_id, "status": "failed" if fail else "placed"}

    @app.get("/orders/{order_id}/logs")
    def order_logs(order_id: str, customer: str, safe: bool = True) -> dict:
        """A customer reads the log lines of their own order (scoped by customer_id)."""
        if safe:
            query = logql.logs({"service_name": SERVICE}, customer_id=customer, order_id=order_id)
        else:
            query = logql.naive_order_query(SERVICE, customer, order_id)
        lines = Loki(loki_url or os.environ["LOKI_URL"]).query_range(query)
        return {"query": query, "lines": [{"body": line.body, **line.labels} for line in lines]}

    return app


_path = os.environ.get("LOG_FILE")
configure(open(_path, "a", buffering=1, encoding="utf-8") if _path else None)
app = create_app()
