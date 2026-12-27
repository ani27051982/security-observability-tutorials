"""The orders API: every request is traced, measured, logged, and guarded.

Author: Animesh Kumar Dubey

Endpoints (all JSON):

* ``POST /orders``          scope ``orders:write``; validated body, unknown fields rejected
* ``GET /orders/{id}``      scope ``orders:read``; your own orders only (``orders-admin`` sees all);
                            someone else's order is a 404, like a missing one, and a security event
* ``GET /orders?status=``   scope ``orders:read``; your orders with that status
* ``POST /admin/faults``    role ``chaos-engineer`` and ``FAULTS_ENABLED=true``; error rate and latency
* ``GET /healthz``, ``GET /metrics`` (OpenMetrics with exemplars when asked for)

Run: ``uvicorn capstone_orders.app:app --no-server-header`` from the lesson's ``python/`` folder.
"""

from __future__ import annotations

import logging
import re
import time
import traceback
from contextlib import contextmanager
from typing import Literal

from fastapi import Depends, FastAPI, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from opentelemetry import propagate, trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace import SpanKind, Status, StatusCode
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from prometheus_client.openmetrics.exposition import CONTENT_TYPE_LATEST as OPENMETRICS
from prometheus_client.openmetrics.exposition import generate_latest as generate_openmetrics
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.exceptions import HTTPException

from . import logs
from .auth import AuthError, JwksCache, Principal, TokenValidator, http_jwks
from .faults import Faults
from .guard import AbuseGuard, injection_signatures
from .redact import redact_text
from .settings import Settings
from .store import OrderStore
from .telemetry import Metrics, route_of, tracer_provider

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cache-Control": "no-store",
}
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
UNOBSERVED = ("/metrics", "/healthz")      # scrapes and probes: no span, no RED sample, no log line
LOG = logging.getLogger("orders")


class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")          # no mass assignment: "owner", "status" are rejected
    sku: str = Field(pattern=r"^[A-Z0-9][A-Z0-9-]{2,31}$")
    quantity: int = Field(ge=1, le=100, strict=True)
    note: str | None = Field(None, max_length=200)
    ship_to_email: str | None = Field(None, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")

    @field_validator("note")
    @classmethod
    def no_control_characters(cls, v: str | None) -> str | None:
        if v is not None and CONTROL_CHARS.search(v):
            raise ValueError("control characters are not allowed")
        return v


class FaultsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    error_rate: float = Field(0.0, ge=0.0, le=1.0)
    latency_ms: int = Field(0, ge=0, le=10_000)


class Denied(Exception):
    """A request refused for a security reason; the status and message the client sees."""

    def __init__(self, status: int, message: str, headers: dict | None = None) -> None:
        self.status, self.message, self.headers = status, message, headers or {}


def create_app(settings: Settings | None = None, validator: TokenValidator | None = None,
               provider: TracerProvider | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    logs.setup(settings.service, settings.log_file)
    provider = provider or tracer_provider(settings.service, settings.otlp_endpoint)
    tracer = provider.get_tracer("capstone_orders")
    validator = validator or TokenValidator(JwksCache(http_jwks(settings.jwks_uri)), settings.issuer,
                                            settings.audience, settings.leeway_s)
    metrics, store, faults = Metrics(), OrderStore(), Faults()
    guard = AbuseGuard(settings.abuse_max_failures, settings.abuse_window_s, settings.abuse_lock_s)
    app = FastAPI(title="orders (capstone)", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings, app.state.faults, app.state.provider = settings, faults, provider

    def event(name: str, **fields) -> None:
        logs.security_event(name, counter=metrics.security, **fields)

    def trace_id() -> str:
        ctx = trace.get_current_span().get_span_context()
        return format(ctx.trace_id, "032x") if ctx.is_valid else ""

    def error(status: int, message: str, headers: dict | None = None, **extra) -> JSONResponse:
        return JSONResponse({"error": message, "trace_id": trace_id(), **extra}, status_code=status, headers=headers)

    def failed(span: trace.Span, exc: Exception) -> None:
        """Mark the span and record the exception; its message can hold what the caller sent."""
        span.record_exception(exc, attributes={"exception.message": redact_text(str(exc)),
                                               "exception.stacktrace": redact_text(traceback.format_exc())})
        span.set_status(Status(StatusCode.ERROR, type(exc).__name__))

    @contextmanager
    def db_span(operation: str):
        with tracer.start_as_current_span(f"db.{operation.lower()}", record_exception=False, set_status_on_exception=False,
                                          attributes={"db.system": "sqlite", "db.operation": operation}) as span:
            try:
                yield
            except Exception as exc:
                failed(span, exc)
                raise

    # ------------------------------------------------------------------ one span, one metric, one log line
    @app.middleware("http")
    async def observe(request: Request, call_next):
        if request.url.path in UNOBSERVED:
            response = await call_next(request)
            response.headers.update(SECURITY_HEADERS)
            return response
        route = route_of(request.url.path)
        started = time.perf_counter()
        with tracer.start_as_current_span(f"{request.method} {route}", context=propagate.extract(request.headers),
                                          kind=SpanKind.SERVER) as span:
            span.set_attributes({"http.request.method": request.method, "http.route": route,
                                 "url.path": redact_text(request.url.path)})
            client = request.client.host if request.client else "unknown"
            if guard.locked(f"ip:{client}"):
                event("abuse.rate_limited", key_type="ip", client=client)
                response = error(429, "too many failed attempts", {"Retry-After": str(int(settings.abuse_lock_s))})
            else:
                try:
                    response = await call_next(request)
                except Exception as exc:  # the client sees a generic 500; the log has the type, the span the error
                    failed(span, exc)
                    logs.log(LOG, logging.ERROR, "unhandled error", error_type=type(exc).__name__)
                    response = error(500, "internal error")
            response.headers.update(SECURITY_HEADERS)
            span.set_attribute("http.response.status_code", response.status_code)
            if response.status_code >= 500:
                span.set_status(Status(StatusCode.ERROR))
            seconds = time.perf_counter() - started
            metrics.observe(request.method, route, response.status_code, seconds)
            logs.log(LOG, logging.INFO, "request", method=request.method, route=route,
                     status=response.status_code, duration_ms=round(seconds * 1000, 1))
        return response

    # ----------------------------------------------------------------------------- authentication
    def authenticate(request: Request) -> Principal:
        client = request.client.host if request.client else "unknown"
        header = request.headers.get("authorization", "")
        try:
            if not header.lower().startswith("bearer "):
                raise AuthError("missing")
            principal = validator.validate(header[7:].strip())
        except AuthError as e:
            if e.reason == "jwks_unavailable":  # our failure: a 5xx the SLO sees, no mark against the client
                logs.log(LOG, logging.ERROR, "token keys unavailable")
                raise Denied(503, "service unavailable")
            event("auth.token_rejected", reason=e.reason, client=client)
            if guard.fail(f"ip:{client}"):
                event("abuse.locked", key_type="ip", client=client)
            raise Denied(401, "invalid or missing token", {"WWW-Authenticate": f'Bearer error="invalid_token"'})
        if guard.locked(f"sub:{principal.subject}"):
            event("abuse.rate_limited", key_type="subject", subject=principal.subject)
            raise Denied(429, "too many failed attempts", {"Retry-After": str(int(settings.abuse_lock_s))})
        trace.get_current_span().set_attribute("enduser.id", principal.subject)
        return principal

    def scope(name: str):
        def check(p: Principal = Depends(authenticate)) -> Principal:
            if name not in p.scopes:
                event("authz.insufficient_scope", required=name, subject=p.subject)
                raise Denied(403, "insufficient scope", {"WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{name}"'})
            return p
        return check

    def inject_faults() -> None:
        state = faults.state()
        if state["latency_ms"]:
            with tracer.start_as_current_span("fault.latency", attributes={"fault.latency_ms": state["latency_ms"]}):
                time.sleep(state["latency_ms"] / 1000)
        if faults.next_fails():
            span = trace.get_current_span()
            span.add_event("fault.injected", {"fault.type": "error"})
            raise Denied(503, "service unavailable (injected fault)")

    # ------------------------------------------------------------------------------------- errors
    @app.exception_handler(Denied)
    async def denied(_request: Request, exc: Denied):
        return error(exc.status, exc.message, exc.headers)

    @app.exception_handler(HTTPException)
    async def http_error(_request: Request, exc: HTTPException):
        return error(exc.status_code, "not found" if exc.status_code == 404 else "request refused")

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        fields = sorted({".".join(str(p) for p in e["loc"][1:]) or e["loc"][0] for e in exc.errors()})
        found = injection_signatures(request.url.path, request.url.query, *[e.get("input") for e in exc.errors()],
                                     *[str(e.get("input")) for e in exc.errors() if isinstance(e.get("input"), dict)])
        if found:
            event("input.injection_attempt", fields=fields, signatures=found)
        else:
            logs.log(LOG, logging.INFO, "validation failed", fields=fields)
        return error(422, "invalid request", fields=fields)

    # ------------------------------------------------------------------------------------- routes
    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/metrics")
    def prom_metrics(request: Request):
        if "application/openmetrics-text" in request.headers.get("accept", ""):
            return Response(generate_openmetrics(metrics.registry), media_type=OPENMETRICS)
        return Response(generate_latest(metrics.registry), media_type=CONTENT_TYPE_LATEST)

    @app.post("/orders", status_code=201, dependencies=[Depends(inject_faults)])
    def create(order: OrderIn, p: Principal = Depends(scope("orders:write"))):
        with db_span("INSERT"):
            saved = store.create(p.subject, order.sku, order.quantity, order.note, order.ship_to_email)
        found = injection_signatures(order.note)
        if found:   # stored (free text is allowed), but flagged: served as JSON with nosniff and CSP it cannot run
            event("input.suspicious_content", order_id=saved["id"], field="note", signatures=found, subject=p.subject)
        logs.log(LOG, logging.INFO, "order created", order_id=saved["id"], sku=saved["sku"],
                 ship_to_email=saved["ship_to_email"], subject=p.subject)
        return saved

    @app.get("/orders/{order_id}", dependencies=[Depends(inject_faults)])
    def read(order_id: int = Path(ge=1, le=2_147_483_647), p: Principal = Depends(scope("orders:read"))):
        with db_span("SELECT"):
            order = store.get(order_id)
        if order is None:
            raise Denied(404, "not found")
        if order["owner"] != p.subject and "orders-admin" not in p.roles:
            event("authz.idor_attempt", order_id=order_id, subject=p.subject)
            if guard.fail(f"sub:{p.subject}"):
                event("abuse.locked", key_type="subject", subject=p.subject)
            raise Denied(404, "not found")           # the same answer as a missing order: no existence oracle
        return order

    @app.get("/orders", dependencies=[Depends(inject_faults)])
    def mine(status: Literal["open", "shipped", "cancelled"] = Query("open"),
             p: Principal = Depends(scope("orders:read"))):
        with db_span("SELECT"):
            return {"orders": store.by_owner(p.subject, status)}

    @app.post("/admin/faults")
    def set_faults(f: FaultsIn, p: Principal = Depends(authenticate)):
        if not settings.faults_enabled:
            raise Denied(404, "not found")
        if "chaos-engineer" not in p.roles:
            event("authz.missing_role", required="chaos-engineer", subject=p.subject)
            raise Denied(403, "forbidden")
        state = faults.set(f.error_rate, f.latency_ms)
        logs.log(logs.SECURITY, logging.WARNING, "faults changed", event="faults.changed", subject=p.subject, **state)
        return state

    return app


def __getattr__(name: str):
    """``capstone_orders.app:app`` for uvicorn, built on first use so importing this module is cheap."""
    if name == "app":
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(name)
