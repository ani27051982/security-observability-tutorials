"""The same service, observable: security events as JSON lines, Prometheus counters, a request id.

Author: Animesh Kumar Dubey

Every security decision leaves exactly one structured event: failed and successful logins,
refused admin calls (``authz_fail`` with actor and resource) and admin changes (``user_deleted``
with actor and target). ``/metrics`` exposes ``security_events_total{event}`` for the alert rules
in ``alerts/security-alerts.yml``. A request id from ``X-Request-ID`` (if it is a UUID) or a new
one ties the event to the access log and to traces, and is echoed in the response. A request that
crashes before it decided anything leaves ``sys_crash`` and a 500 with the same id.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
import uuid
from typing import Callable

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel

from owasp_a09_fixed.events import SecurityLog

SALT = b"a09-demo-salt"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _hash(password: str) -> bytes:
    # JSON can carry half a surrogate pair ("\\ud800"), which plain UTF-8 refuses: a wrong password, not a crash
    return hashlib.scrypt(password.encode("utf-8", "surrogatepass"), salt=SALT, n=2**14, r=8, p=1)


class Credentials(BaseModel):
    username: str
    password: str


def create_app(log_file: str | None = None, clock: Callable[[], float] = time.time) -> FastAPI:
    app = FastAPI(title="A09 service (fixed)")
    users = {"alice": _hash("correct-horse-battery-staple-9"), "admin": _hash("dev-only-not-a-secret"),
             "bob": _hash("plum-tractor-anvil-77")}
    sec = SecurityLog("a09-fixed", log_file=log_file, clock=clock)
    app.state.security, app.state.users = sec, users

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        given = request.headers.get("x-request-id", "").lower()
        request.state.request_id = given if UUID_RE.match(given) else str(uuid.uuid4())  # never trust free text
        try:
            response = await call_next(request)
        except Exception as exc:  # the type only: a message can repeat what the caller sent
            sec.emit("sys_crash", request.state.request_id, resource=request.url.path, action=request.method,
                     error=type(exc).__name__, source_ip=source(request))
            raise  # the server logs the traceback
        response.headers["X-Request-ID"] = request.state.request_id
        return response

    @app.exception_handler(Exception)
    async def crashed(request: Request, _exc: Exception) -> JSONResponse:
        """The answer to a crash is written outside the middleware, so it needs the header here."""
        return JSONResponse({"detail": "internal error"}, 500, {"X-Request-ID": request.state.request_id})

    def source(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(sec.registry), media_type=CONTENT_TYPE_LATEST)

    @app.post("/login")
    def login(body: Credentials, request: Request) -> dict:
        expected = users.get(body.username)
        if expected is None or not hmac.compare_digest(_hash(body.password), expected):
            sec.login_failed(request.state.request_id, body.username, source(request),
                             known=expected is not None)  # no password field
            raise HTTPException(401, "invalid username or password")
        sec.login_succeeded(request.state.request_id, body.username, source(request))
        return {"user": body.username}

    @app.delete("/admin/users/{name}")
    def delete_user(name: str, request: Request, x_user: str = Header(...)) -> dict:
        if x_user != "admin":
            sec.emit("authz_fail", request.state.request_id, user=x_user, resource=f"/admin/users/{name}",
                     action="delete", source_ip=source(request))
            raise HTTPException(403, "admins only")
        if users.pop(name, None) is None:
            raise HTTPException(404, "unknown user")
        sec.forget(name)
        sec.emit("user_deleted", request.state.request_id, user=x_user, target=name, source_ip=source(request))
        return {"deleted": name}

    return app


app = create_app(log_file=os.environ.get("A09_LOG_FILE"))
