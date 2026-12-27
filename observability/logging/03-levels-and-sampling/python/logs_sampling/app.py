"""A service that logs a lot, with runtime log levels and a choice of volume policy.

Author: Animesh Kumar Dubey

``LOG_POLICY`` picks how lines are thinned (see ``POLICIES``); ``LOG_SAMPLE_RATE`` the share of ordinary
requests kept by ``sampled``; ``ADMIN_TOKEN`` turns on ``PUT /admin/loggers/{name}`` for temporary levels.
Each request logs six lines at INFO: received, three ``cache.miss`` from a hot loop, the payment outcome and
completed; a seventh, ``db.query``, is DEBUG. ``?fail=1`` makes the payment fail, ``?slow_ms=`` makes the request slow.
"""

from __future__ import annotations

import logging
import os
import random
import re
import secrets
import sys
import time
from typing import Callable, TextIO

import structlog
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

from .levels import TemporaryLevels, token_ok
from .sampling import RateLimitFilter, RequestBufferHandler

POLICIES = ("everything", "warn-only", "rate-limited", "random-lines", "sampled")
NOISY_EVENTS = {"cache.miss"}
log = structlog.get_logger("shop")
db_log = structlog.get_logger("shop.db")
TRACE_ID = re.compile(r"[0-9a-f]{32}")  # W3C trace context: lower-case hex


class RandomLineFilter(logging.Filter):
    """Keep each line with probability ``rate``, independently: the shortcut the lesson measures."""

    def __init__(self, rate: float, seed: int = 7):
        super().__init__()
        self.rate, self.random = rate, random.Random(seed)

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno >= logging.WARNING or self.random.random() < self.rate


def configure(stream: TextIO | None, policy: str = "everything", rate: float = 0.1, per_second: float = 10.0,
              clock: Callable[[], float] = time.monotonic) -> RequestBufferHandler | None:
    """Wire structlog to one JSON handler and apply ``policy``; return the request buffer for ``sampled``."""
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}; use one of {POLICIES}")
    pre = [structlog.contextvars.merge_contextvars, structlog.stdlib.add_log_level, structlog.stdlib.add_logger_name]
    out = logging.StreamHandler(stream or sys.stdout)
    out.setFormatter(structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=pre,
        processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                    structlog.processors.JSONRenderer(sort_keys=True)]))
    structlog.configure(processors=[structlog.stdlib.filter_by_level, *pre,
                                    structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
                        logger_factory=structlog.stdlib.LoggerFactory(),
                        wrapper_class=structlog.stdlib.BoundLogger, cache_logger_on_first_use=False)
    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.setLevel(logging.WARNING if policy == "warn-only" else logging.INFO)
    for name in ("shop", "shop.db", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.NOTSET)
        logging.getLogger(name).handlers.clear()
        logging.getLogger(name).propagate = True
    buffer = None
    handler: logging.Handler = out
    if policy == "sampled":
        buffer = handler = RequestBufferHandler(out, rate=rate)
    if policy in ("rate-limited", "sampled"):
        handler.addFilter(RateLimitFilter(per_second, clock=clock, events=NOISY_EVENTS))
    if policy == "random-lines":
        handler.addFilter(RandomLineFilter(rate))
    root.addHandler(handler)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # the test client's own request lines
    return buffer


def do_work(order: int, fail: bool) -> None:
    """The business logic: six lines at INFO and one at DEBUG."""
    log.info("request.received", order=order)
    for shard in range(3):
        log.info("cache.miss", key=f"price:{order}:{shard}")  # the hot loop that dominates volume
    db_log.debug("db.query", sql="select * from prices where sku = ?", rows=3)
    if fail:
        log.error("payment.failed", order=order, reason="card_declined")
    else:
        log.info("payment.authorized", order=order, amount_cents=4999)
    log.info("request.completed", order=order, status=502 if fail else 200)


class LevelChange(BaseModel):
    level: str
    ttl_seconds: float = 600


def create_app(buffer: RequestBufferHandler | None, levels: TemporaryLevels, admin_token: str | None) -> FastAPI:
    app = FastAPI(title="levels and sampling")

    @app.middleware("http")
    async def scope(request: Request, call_next):
        for name in levels.expire():
            log.warning("log_level.reverted", target_logger=name)  # "logger" is taken by add_logger_name
        trace_id = request.headers.get("x-trace-id", "")
        if not TRACE_ID.fullmatch(trace_id):  # the caller chose it, and keep_trace() reads its last 14 digits
            trace_id = secrets.token_hex(16)
        with structlog.contextvars.bound_contextvars(trace_id=trace_id):
            if buffer is None:
                return await call_next(request)
            with buffer.request(trace_id):
                return await call_next(request)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/work")
    def work(order: int = 1, fail: bool = False, slow_ms: int = 0) -> dict:
        time.sleep(slow_ms / 1000)
        do_work(order, fail)
        return {"order": order, "status": "failed" if fail else "ok"}

    def require(token: str | None) -> None:
        if not token_ok(token, admin_token):
            raise HTTPException(status_code=403, detail="admin token required")

    @app.put("/admin/loggers/{name}")
    def set_level(name: str, change: LevelChange, x_admin_token: str | None = Header(default=None)) -> dict:
        require(x_admin_token)
        try:
            override = levels.set(name, change.level, change.ttl_seconds)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        log.warning("log_level.changed", target_logger=name, new_level=override.level, ttl_seconds=change.ttl_seconds)
        return {"logger": name, "level": override.level, "reverts_in_seconds": change.ttl_seconds}

    @app.get("/admin/loggers/{name}")
    def get_level(name: str, x_admin_token: str | None = Header(default=None)) -> dict:
        require(x_admin_token)
        return {"logger": name, "effective_level": levels.effective(name), "overridden": name in levels.active}

    return app


def from_environment() -> FastAPI:
    path = os.environ.get("LOG_FILE")
    stream = open(path, "a", buffering=1, encoding="utf-8") if path else None
    buffer = configure(stream, os.environ.get("LOG_POLICY", "everything"), float(os.environ.get("LOG_SAMPLE_RATE", "0.1")))
    return create_app(buffer, TemporaryLevels(), os.environ.get("ADMIN_TOKEN"))


app = from_environment()
