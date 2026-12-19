"""An orders service with six common misconfigurations (OWASP A02:2025, vulnerable).

Author: Animesh Kumar Dubey

Nothing here is a coding bug in the business logic; every hole is a setting:

* default credentials: ``admin`` / ``admin`` when ``OWASP_A02_ADMIN_PASSWORD`` is not set;
* ``FastAPI(debug=True)``: an unhandled error returns the traceback, message and all;
* debug routes left on: ``/debug/env`` dumps the environment, ``/docs`` the whole API;
* CORS ``allow_origins=["*"]`` with credentials: Starlette then reflects *any* origin;
* no security headers (CSP, frame-ancestors, nosniff, HSTS, Referrer-Policy);
* XML import with external entities switched on: ``<!ENTITY x SYSTEM "file:///...">`` reads files.

Runs only inside tests, on 127.0.0.1.
"""

from __future__ import annotations

import io
import os
import xml.sax
import xml.sax.handler

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

ORDERS = {1: {"id": 1, "item": "keyboard", "total_eur": 49}, 2: {"id": 2, "item": "monitor", "total_eur": 189}}

INDEX = """<!doctype html><html><head><title>Orders</title></head><body>
<h1>Orders</h1><p><a href="/api/orders/1">order 1</a> <a href="/api/orders/7">order 7</a></p>
</body></html>"""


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
    parser.setFeature(xml.sax.handler.feature_external_ges, True)  # BUG: external entities on
    parser.parse(io.BytesIO(body))
    return handler.items


def create_app(env: dict | None = None) -> FastAPI:
    env = dict(os.environ if env is None else env)
    admin_password = env.get("OWASP_A02_ADMIN_PASSWORD", "admin")  # BUG: a shipped default
    app = FastAPI(title="A02 vulnerable", debug=True)  # BUG: tracebacks to the client, /docs on
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,  # BUG
                       allow_methods=["*"], allow_headers=["*"])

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
        ok = body.get("username") == "admin" and body.get("password") == admin_password
        return {"admin": ok}

    @app.get("/debug/env")
    def debug_env() -> dict:  # BUG: left in from development
        return dict(sorted(env.items()))

    @app.post("/api/orders/import")
    async def import_orders(request: Request) -> dict:
        return {"items": parse_order_xml(await request.body())}

    return app
