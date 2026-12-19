"""A shop API that builds SQL, shell commands, templates and LDAP filters by string concatenation
(OWASP A05:2025, vulnerable).

Author: Animesh Kumar Dubey

* ``GET /api/products?category=``   SQL injection (UNION extraction, time-based blind on PostgreSQL)
* ``POST /api/login``               SQL injection (``admin'--`` skips the password check)
* ``GET /api/tools/lookup?host=``   OS command injection (``shell=True``)
* ``POST /api/greeting``            server-side template injection (Jinja2, up to code execution)
* ``POST /api/ldap/login``          LDAP filter injection (``*`` as the password)

The database is SQLite in memory unless ``OWASP_A05_DATABASE_URL`` points at PostgreSQL.
Runs only inside tests, on 127.0.0.1.
"""

from __future__ import annotations

import os
import subprocess

from fastapi import FastAPI, HTTPException
from jinja2 import Environment
from ldap3.core.exceptions import LDAPException
from pydantic import BaseModel

from owasp_a05_vuln.backends import BASE_DN, Database, default_passwords, directory, sha256


class Login(BaseModel):
    username: str
    password: str


class Greeting(BaseModel):
    name: str


def create_app(database_url: str | None = None, passwords: dict[str, str] | None = None) -> FastAPI:
    passwords = default_passwords(passwords)
    db = Database(database_url or os.environ.get("OWASP_A05_DATABASE_URL"), passwords)
    ldap = directory(passwords).lesson_admin
    app = FastAPI(title="A05 vulnerable")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/api/products")
    def products(category: str) -> list[dict]:
        sql = f"SELECT id, name, price_eur FROM products WHERE category = '{category}'"  # BUG
        try:
            rows = db.query(sql)  # nosemgrep
        except Exception as e:  # noqa: BLE001 - the database error goes back to the client too
            raise HTTPException(500, f"query failed: {e}") from None
        return [{"id": r[0], "name": r[1], "price_eur": r[2]} for r in rows]

    @app.post("/api/login")
    def login(body: Login) -> dict:
        sql = (f"SELECT id, username FROM users WHERE username = '{body.username}' "  # BUG
               f"AND password_hash = '{sha256(body.password)}'")
        rows = db.query(sql)  # nosemgrep
        if not rows:
            raise HTTPException(401, "bad credentials")
        return {"user": rows[0][1]}

    @app.get("/api/tools/lookup")
    def lookup(host: str) -> dict:
        proc = subprocess.run(f"getent hosts {host}", shell=True, capture_output=True, text=True,  # BUG  # nosemgrep
                              timeout=10)
        return {"output": proc.stdout}

    @app.post("/api/greeting")
    def greeting(body: Greeting) -> dict:
        return {"message": Environment().from_string("Hello " + body.name + "!").render()}  # BUG  # nosemgrep

    @app.post("/api/ldap/login")
    def ldap_login(body: Login) -> dict:
        query = f"(&(uid={body.username})(userPassword={body.password}))"  # BUG
        try:
            ldap.search(BASE_DN, query, attributes=["uid"])
        except LDAPException:
            raise HTTPException(400, "bad filter") from None
        if not ldap.entries:
            raise HTTPException(401, "bad credentials")
        return {"user": str(ldap.entries[0].uid)}

    return app


app = create_app()
