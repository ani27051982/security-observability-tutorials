"""HTTP: ``/vulnerable/account`` and ``/fixed/account`` behind their CORS policy and headers.

Author: Animesh Kumar Dubey

The account endpoint reads a session cookie, the case where a CORS mistake turns into data theft.
"""

from __future__ import annotations

import logging

from fastapi import Cookie, FastAPI, HTTPException, Request as HttpRequest
from fastapi.responses import JSONResponse, Response

from . import cors
from .headers import API_SECURITY_HEADERS

log = logging.getLogger("api_headers_cors")

SESSIONS = {"lab-session-alice": {"email": "alice@example.test", "iban_last4": "4242", "balance_cents": 125_000}}


def create_app() -> FastAPI:
    app = FastAPI(title="Security headers and CORS")

    @app.middleware("http")
    async def policy(request: HttpRequest, call_next):
        path = request.url.path
        req = cors.Request(request.method, request.headers.get("origin"),
                           request.headers.get("access-control-request-method"),
                           request.headers.get("access-control-request-headers"))
        variant = "fixed" if path.startswith("/fixed/") else "vulnerable" if path.startswith("/vulnerable/") else None
        if variant and req.preflight:
            response = Response(status_code=204)
        else:
            try:
                response = await call_next(request)
            except Exception:  # left alone, a crash is answered outside this middleware, without the headers
                log.exception("%s failed", request.method)
                response = JSONResponse({"detail": "internal error"}, status_code=500)
        if variant == "vulnerable":
            response.headers.update(cors.vulnerable(req))
        elif variant == "fixed":
            response.headers.update(cors.strict(req))
            response.headers.update(API_SECURITY_HEADERS)
        return response

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    def account(session: str) -> dict:
        data = SESSIONS.get(session)
        if data is None:
            raise HTTPException(401, "no session")
        return data

    @app.get("/vulnerable/account")
    def v_account(session: str = Cookie(default="")) -> dict:
        return account(session)

    @app.get("/fixed/account")
    def f_account(session: str = Cookie(default="")) -> dict:
        return account(session)

    return app


app = create_app()
