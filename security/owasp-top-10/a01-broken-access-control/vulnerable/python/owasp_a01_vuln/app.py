"""Invoices API that checks WHO you are but never WHAT you may do (OWASP A01:2025, vulnerable).

Author: Animesh Kumar Dubey

Four classic holes, each one line of "missing check":

* ``GET /api/invoices/{id}``  IDOR: any signed-in user reads any invoice by guessing the id.
* ``GET /api/files?name=``     path traversal: ``../`` walks out of the documents folder.
* ``GET /admin/report``        forced browsing: "nobody links to it", so it has no auth at all.
* ``DELETE /api/users/{name}`` missing function-level check: signed in is enough to delete anyone.
* ``PATCH /api/me``            mass assignment: the body may set ``role``.

Runs only inside tests, on 127.0.0.1. Users come from ``OWASP_A01_USERS``
(``name:password:role,...``); without it every password is random, so nobody can sign in.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

INVOICES = {
    1001: {"id": 1001, "owner": "alice", "amount_eur": 120, "iban": "DE00 DEMO 0000 0000 0001"},
    1002: {"id": 1002, "owner": "bob", "amount_eur": 9800, "iban": "DE00 DEMO 0000 0000 0002"},
    1003: {"id": 1003, "owner": "alice", "amount_eur": 45, "iban": "DE00 DEMO 0000 0000 0001"},
    1004: {"id": 1004, "owner": "carol", "amount_eur": 310, "iban": "DE00 DEMO 0000 0000 0003"},
}


def parse_users(spec: str | None) -> dict[str, dict]:
    """``alice:pw:user,admin:pw:admin`` -> {name: {password, role, display_name}}."""
    if not spec:
        return {n: {"password": secrets.token_urlsafe(16), "role": r, "display_name": n.title()}
                for n, r in (("alice", "user"), ("bob", "user"), ("carol", "user"), ("admin", "admin"))}
    users = {}
    for item in spec.split(","):
        name, password, role = item.strip().split(":")
        users[name] = {"password": password, "role": role, "display_name": name.title()}
    return users


def create_app(users: dict[str, dict] | None = None, docs_dir: Path | str | None = None) -> FastAPI:
    users = users if users is not None else parse_users(os.environ.get("OWASP_A01_USERS"))
    docs = Path(docs_dir or os.environ.get("OWASP_A01_DOCS", Path(__file__).parent / "docs"))
    invoices = {k: dict(v) for k, v in INVOICES.items()}
    app = FastAPI(title="A01 vulnerable")
    basic = HTTPBasic()

    def current_user(creds: HTTPBasicCredentials = Depends(basic)) -> str:
        user = users.get(creds.username)
        if not user or not secrets.compare_digest(user["password"], creds.password):
            raise HTTPException(401, "bad credentials", headers={"WWW-Authenticate": "Basic"})
        return creds.username

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/api/invoices/{invoice_id}")
    def invoice(invoice_id: int, me: str = Depends(current_user)) -> dict:
        found = invoices.get(invoice_id)  # BUG: no "found['owner'] == me" check
        if not found:
            raise HTTPException(404, "no such invoice")
        return found

    @app.get("/api/files")
    def read_file(name: str, me: str = Depends(current_user)) -> dict:
        path = docs / name  # BUG: "../" and absolute paths leave the folder
        if not path.is_file():
            raise HTTPException(404, "no such file")
        return {"name": name, "content": path.read_text(encoding="utf-8")}

    @app.get("/admin/report")
    def admin_report() -> dict:  # BUG: no Depends at all, "the UI never links here"
        return {"users": [{"name": n, "role": u["role"]} for n, u in sorted(users.items())],
                "revenue_eur": sum(i["amount_eur"] for i in invoices.values())}

    @app.delete("/api/users/{name}")
    def delete_user(name: str, me: str = Depends(current_user)) -> dict:
        if name not in users:  # BUG: authenticated, but nobody asked whether `me` is an admin
            raise HTTPException(404, "no such user")
        del users[name]
        return {"deleted": name, "by": me}

    @app.patch("/api/me")
    def update_me(body: dict, me: str = Depends(current_user)) -> dict:
        users[me].update(body)  # BUG: {"role": "admin"} is accepted like any other field
        return {"name": me, "role": users[me]["role"], "display_name": users[me]["display_name"]}

    @app.get("/api/me")
    def whoami(me: str = Depends(current_user)) -> dict:
        return {"name": me, "role": users[me]["role"], "display_name": users[me]["display_name"]}

    return app


app = create_app()
