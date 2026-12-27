"""Checkout and payments: two services, one trace, and the trace id on every log line of both.

Author: Animesh Kumar Dubey

* A middleware continues the caller's trace from the W3C ``traceparent`` header (or starts one), makes the
  server span current for the whole request, and returns ``x-trace-id`` so a support ticket can quote it.
  Every request ends with one ``request.completed`` line, a crashed or cancelled one too (status 500).
* ``POST /checkout`` logs, calls payments with ``traceparent`` injected, then runs a fraud check on a
  thread pool. ``POST /checkout?pool=naive`` submits that work with ``loop.run_in_executor``, which does not
  copy context variables: the fraud check's lines lose the trace id and the request id.
  The default copies the context into the thread (``contextvars.copy_context().run``).
* ``POST /payments/charge`` is the downstream service; in the integration test it runs as its own process.
"""

from __future__ import annotations

import asyncio
import contextvars
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx
import structlog
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from opentelemetry import propagate, trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace import SpanKind, Status, StatusCode

from .telemetry import configure_logging, make_tracer_provider, open_log_stream

log = structlog.get_logger("shop")
POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="fraud")


def fraud_check(tracer: trace.Tracer, order_id: str) -> str:
    with tracer.start_as_current_span("fraud.check"):
        log.info("fraud.checked", order_id=order_id, verdict="ok")
    return "ok"


async def run_in_pool(pool: str, fn, *args):
    loop = asyncio.get_running_loop()
    if pool == "naive":
        return await loop.run_in_executor(POOL, fn, *args)  # context variables do NOT cross into the thread
    ctx = contextvars.copy_context()
    return await loop.run_in_executor(POOL, ctx.run, fn, *args)  # the span and request_id go with the task


def create_app(service: str, provider: TracerProvider, payments: httpx.AsyncClient | None = None) -> FastAPI:
    app = FastAPI(title=service)
    tracer = provider.get_tracer(service)
    app.state.payments = payments

    @app.middleware("http")
    async def traced(request: Request, call_next):
        parent = propagate.extract(dict(request.headers))  # W3C traceparent / tracestate
        route = request.url.path
        request_id = request.headers.get("x-request-id", uuid.uuid4().hex[:12])
        # bound_contextvars restores the caller's values on exit; clear_contextvars() would wipe them, and an
        # in-process call (a test client, an ASGI sub-app) would then log the callee's request id afterwards.
        with tracer.start_as_current_span(f"{request.method} {route}", context=parent, kind=SpanKind.SERVER) as span, \
                structlog.contextvars.bound_contextvars(request_id=request_id):
            trace_id = request.state.trace_id = format(span.get_span_context().trace_id, "032x")
            status, crash = 500, None  # what the client gets when no response comes back
            try:
                response = await call_next(request)
                status = response.status_code
                response.headers["x-trace-id"] = trace_id
                return response
            except BaseException as exc:  # a cancelled request (shutdown) as well
                crash = exc
                raise
            finally:  # not after the call: an exception would skip it, and the worst requests would have no line
                span.set_attribute("http.response.status_code", status)
                if status >= 500:
                    span.set_status(Status(StatusCode.ERROR))
                fields = {"method": request.method, "path": route, "status": status}
                if crash is None:
                    log.info("request.completed", **fields)
                else:  # the server logs the traceback again, but after the span has ended: without a trace id
                    log.error("request.completed", **fields, error=type(crash).__name__, exc_info=crash)

    @app.exception_handler(Exception)
    async def crashed(request: Request, _exc: Exception) -> PlainTextResponse:
        """The 500 of a crash is written outside the middleware, so it needs the header here."""
        return PlainTextResponse("Internal Server Error", 500, {"x-trace-id": request.state.trace_id})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/checkout")
    async def checkout(order_id: str = "o-1", pool: str = "copy") -> dict:
        log.info("checkout.started", order_id=order_id)
        headers: dict[str, str] = {}
        with tracer.start_as_current_span("POST /payments/charge", kind=SpanKind.CLIENT):
            propagate.inject(headers)  # traceparent of the client span: the downstream server span's parent
            reply = await app.state.payments.post("/payments/charge", params={"order_id": order_id}, headers=headers)
        verdict = await run_in_pool(pool, fraud_check, tracer, order_id)
        log.info("checkout.completed", order_id=order_id, payment=reply.json()["status"], fraud=verdict)
        return {"order_id": order_id, "payment": reply.json()["status"], "fraud": verdict}

    @app.post("/payments/charge")
    def charge(order_id: str) -> dict:
        log.info("payment.charged", order_id=order_id, amount_cents=4999)
        return {"status": "charged"}

    return app


def from_environment() -> FastAPI:
    service = os.environ.get("SERVICE_NAME", "checkout")
    configure_logging(service, open_log_stream())
    provider = make_tracer_provider(service)
    app = create_app(service, provider)
    payments_url = os.environ.get("PAYMENTS_URL")
    transport = None if payments_url else httpx.ASGITransport(app=app)  # one process plays both roles
    app.state.payments = httpx.AsyncClient(base_url=payments_url or "http://payments", transport=transport, timeout=10)
    return app


app = from_environment()
