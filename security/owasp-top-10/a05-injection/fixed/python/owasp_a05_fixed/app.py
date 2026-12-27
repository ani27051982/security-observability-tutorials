"""The same shop API with every interpreter given data as data (OWASP A05:2025, fixed).

Author: Animesh Kumar Dubey

* SQL: placeholders (``?`` / ``%s``); the driver sends the value separately from the statement.
* Shell: no shell. The host name is checked against the DNS grammar and passed as one argv element.
* Template: a constant template, the name passed as a variable, in Jinja2's sandbox with autoescape.
* LDAP: the user name escaped with RFC 4515 rules for the lookup, then a bind with the password
  (the directory checks it; an empty password is refused, because a bind with a name and no
  password is an "unauthenticated bind", which proves nothing and which a directory may accept).

Each rejected input is logged as one ``security_event`` JSON line.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading

from fastapi import FastAPI, HTTPException, Request
from jinja2.sandbox import SandboxedEnvironment
from ldap3 import MOCK_SYNC, Connection
from ldap3.utils.conv import escape_filter_chars
from pydantic import BaseModel

from owasp_a05_fixed.backends import BASE_DN, Database, default_passwords, directory, sha256

log = logging.getLogger("owasp_a05_fixed.security")
HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
GREETING = SandboxedEnvironment(autoescape=True).from_string("Hello {{ name }}!")


class Login(BaseModel):
    username: str
    password: str


class Greeting(BaseModel):
    name: str


def security_event(request: Request, field: str, value: str) -> None:
    log.warning(json.dumps({"security_event": "injection_rejected", "path": request.url.path, "field": field,
                            "value": value[:200]}, sort_keys=True))


def create_app(database_url: str | None = None, passwords: dict[str, str] | None = None) -> FastAPI:
    passwords = default_passwords(passwords)
    db = Database(database_url or os.environ.get("OWASP_A05_DATABASE_URL"), passwords)
    server = directory(passwords)
    ldap, ldap_lock = server.lesson_admin, threading.Lock()
    m = db.mark
    app = FastAPI(title="A05 fixed")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/api/products")
    def products(category: str) -> list[dict]:
        rows = db.query(f"SELECT id, name, price_eur FROM products WHERE category = {m}", (category,))
        return [{"id": r[0], "name": r[1], "price_eur": r[2]} for r in rows]

    @app.post("/api/login")
    def login(body: Login) -> dict:
        rows = db.query(f"SELECT id, username FROM users WHERE username = {m} AND password_hash = {m}",
                        (body.username, sha256(body.password)))
        if not rows:
            raise HTTPException(401, "bad credentials")
        return {"user": rows[0][1]}

    @app.get("/api/tools/lookup")
    def lookup(host: str, request: Request) -> dict:
        if not HOSTNAME.fullmatch(host):
            security_event(request, "host", host)
            raise HTTPException(400, "not a host name")
        proc = subprocess.run(["getent", "hosts", host], capture_output=True, text=True, timeout=10)  # no shell
        return {"output": proc.stdout}

    @app.post("/api/greeting")
    def greeting(body: Greeting) -> dict:
        return {"message": GREETING.render(name=body.name)}

    @app.post("/api/ldap/login")
    def ldap_login(body: Login) -> dict:
        with ldap_lock:  # ldap.entries belongs to the shared connection: the next search replaces it
            ldap.search(BASE_DN, f"(uid={escape_filter_chars(body.username)})", attributes=["uid"])
            found = [(e.entry_dn, str(e.uid)) for e in ldap.entries]
        if len(found) != 1 or not body.password:
            raise HTTPException(401, "bad credentials")
        dn, uid = found[0]
        if not Connection(server, user=dn, password=body.password, client_strategy=MOCK_SYNC).bind():
            raise HTTPException(401, "bad credentials")
        return {"user": uid}

    return app


app = create_app()
