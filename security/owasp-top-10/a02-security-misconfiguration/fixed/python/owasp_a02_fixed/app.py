"""The same orders service with hardened settings (OWASP A02:2025, fixed).

Author: Animesh Kumar Dubey

* No default credentials: ``create_app`` refuses to start without an admin password of at least
  16 characters that is not on the list of shipped defaults (fail closed, at startup, not at login).
* ``debug=False``, ``/docs`` and ``/openapi.json`` off; errors answer ``{"error", "correlation_id"}``
  and the details go to the server log under the same id.
* No debug routes.
* CORS: an explicit list of origins (``OWASP_A02_ALLOWED_ORIGINS``), never ``*`` with credentials.
* Security headers on every response (one middleware, one table).
* XML: a document with a ``<!DOCTYPE>`` is refused before any entity is read, the same rule as
  Java's ``disallow-doctype-decl``.
"""

from __future__ import annotations

import hmac
import io
import logging
import os
import uuid
import xml.sax
import xml.sax.handler

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

log = logging.getLogger("owasp_a02_fixed")

ORDERS = {1: {"id": 1, "item": "keyboard", "total_eur": 49}, 2: {"id": 2, "item": "monitor", "total_eur": 189}}

INDEX = """<!doctype html><html><head><title>Orders</title></head><body>
<h1>Orders</h1><p><a href="/api/orders/1">order 1</a> <a href="/api/orders/7">order 7</a></p>
</body></html>"""

# Passwords products ship with or people type first; refusing them at startup costs nothing.
KNOWN_DEFAULTS = {"admin", "password", "changeme", "admin123", "secret", "root", "default", "letmein"}

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class InsecureConfiguration(RuntimeError):
    """Raised at startup; the process exits instead of serving with a weak setting."""


def check_admin_password(password: str | None) -> str:
    if not password:
        raise InsecureConfiguration("OWASP_A02_ADMIN_PASSWORD is not set; there is no default")
    if password.lower() in KNOWN_DEFAULTS or len(password) < 16:
        raise InsecureConfiguration("OWASP_A02_ADMIN_PASSWORD is a known default or shorter than 16 characters")
    return password


class _NoDoctype(xml.sax.handler.LexicalHandler):
    def startDTD(self, name, public_id, system_id):
        raise ValueError("DOCTYPE is not allowed")


class _Items(xml.sax.handler.ContentHandler):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[str] = []
        self._text: list[str] | None = None

    def startElement(self, name, attrs):
        if name == "item":
            self._text = []

    def characters(self, content):
        if self._text is not None:
            self._text.append(content)

    def endElement(self, name):
        if name == "item" and self._text is not None:
            self.items.append("".join(self._text).strip())
            self._text = None


def parse_order_xml(body: bytes) -> list[str]:
    handler = _Items()
    parser = xml.sax.make_parser()
    parser.setContentHandler(handler)
    parser.setFeature(xml.sax.handler.feature_external_ges, False)
    parser.setFeature(xml.sax.handler.feature_external_pes, False)
    parser.setProperty(xml.sax.handler.property_lexical_handler, _NoDoctype())
    parser.parse(io.BytesIO(body))
    return handler.items


def create_app(env: dict | None = None) -> FastAPI:
    env = dict(os.environ if env is None else env)
    admin_password = check_admin_password(env.get("OWASP_A02_ADMIN_PASSWORD")).encode()
    origins = [o.strip() for o in env.get("OWASP_A02_ALLOWED_ORIGINS", "https://shop.example").split(",") if o.strip()]
    if "*" in origins:
        raise InsecureConfiguration("a wildcard origin is not allowed together with credentials")
    app = FastAPI(title="A02 fixed", debug=False, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True,
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.exception_handler(Exception)
    async def generic_error(request: Request, exc: Exception) -> JSONResponse:
        correlation_id = uuid.uuid4().hex
        log.error("unhandled error correlation_id=%s path=%s", correlation_id, request.url.path, exc_info=exc)
        return JSONResponse({"error": "internal error", "correlation_id": correlation_id}, status_code=500,
                            headers=SECURITY_HEADERS)

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return INDEX

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/api/orders/{order_id}")
    def order(order_id: int) -> dict:
        if order_id not in ORDERS:
            dsn = env.get("OWASP_A02_DATABASE_URL", "postgresql://orders@db.internal:5432/orders")
            raise ConnectionError(f"archive lookup failed for order {order_id} via {dsn}")
        return ORDERS[order_id]

    @app.post("/admin/login")
    def admin_login(body: dict) -> dict:
        given = str(body.get("password", "")).encode("utf-8", "replace")  # bytes: str must be ASCII-only here
        ok = body.get("username") == "admin" and hmac.compare_digest(given, admin_password)
        return {"admin": ok}

    @app.post("/api/orders/import")
    async def import_orders(request: Request) -> dict:
        try:
            return {"items": parse_order_xml(await request.body())}
        except (ValueError, xml.sax.SAXException) as e:
            raise HTTPException(400, "rejected XML: " + ("DOCTYPE is not allowed" if "DOCTYPE" in str(e)
                                                          else "not well-formed")) from None

    return app
