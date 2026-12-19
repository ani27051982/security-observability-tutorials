"""A signup and payment API that makes every classic logging mistake, and a pipeline that redacts them.

Author: Animesh Kumar Dubey

The handlers log what real code logs by accident: a whole request model (password and card included), all
request headers (``Authorization``), a third-party SDK line with the card number as a ``%s`` argument, a
dataclass whose ``repr`` has the e-mail, and an exception whose message names the customer. uvicorn's access
log adds the query string (``?email=...&token=...``). ``REDACT=0`` turns the redaction off, to see the leak.
"""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass
from typing import TextIO

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .redact import redact_event

log = structlog.get_logger("accounts")
sdk = logging.getLogger("payments.sdk")


@dataclass
class User:
    user_id: int
    email: str


class Signup(BaseModel):
    name: str
    email: str
    password: str
    card_number: str


def configure(stream: TextIO | None = None, redact: bool = True) -> None:
    pre = [structlog.contextvars.merge_contextvars, structlog.stdlib.add_log_level, structlog.stdlib.add_logger_name]
    final = [structlog.stdlib.ProcessorFormatter.remove_processors_meta, structlog.processors.format_exc_info]
    if redact:
        final.append(redact_event)  # last before rendering: sees the traceback and foreign lines too
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=pre, processors=[*final, structlog.processors.JSONRenderer(sort_keys=True, default=str)]))
    structlog.configure(processors=[*pre, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
                        logger_factory=structlog.stdlib.LoggerFactory(),
                        wrapper_class=structlog.stdlib.BoundLogger, cache_logger_on_first_use=False)
    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).handlers.clear()
        logging.getLogger(name).setLevel(logging.NOTSET)
        logging.getLogger(name).propagate = True
    logging.getLogger("httpx").setLevel(logging.WARNING)


def create_app() -> FastAPI:
    app = FastAPI(title="accounts (PII redaction)")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/signup", status_code=201)
    def signup(body: Signup) -> dict:
        log.info("signup.received", body=body.model_dump())  # mistake 1: the whole model
        log.info("user.loaded", user=User(42, body.email))  # mistake 2: an object whose repr has PII
        sdk.info("charging card %s for %s", body.card_number, body.email)  # mistake 3: a library's %s args
        return {"user_id": 42}

    @app.get("/profile")
    def profile(request: Request) -> dict:
        log.info("auth.checked", headers=dict(request.headers))  # mistake 4: every header
        return {"user_id": 42}

    @app.get("/search")
    def search(email: str, token: str = "") -> dict:
        return {"results": 0}  # mistake 5 is uvicorn's: the access log prints the query string

    @app.post("/pay")
    def pay(body: Signup) -> JSONResponse:
        try:
            raise ValueError(f"card {body.card_number} declined for {body.email}")  # mistake 6: PII in an error
        except ValueError:
            log.exception("payment.failed")
            return JSONResponse({"error": "declined"}, status_code=402)

    return app


configure(open(os.environ["LOG_FILE"], "a", buffering=1, encoding="utf-8") if os.environ.get("LOG_FILE") else None,
          redact=os.environ.get("REDACT", "1") != "0")
app = create_app()
