"""The same invoices API with access control on every route (OWASP A01:2025, fixed).

Author: Animesh Kumar Dubey

What changed against ``owasp_a01_vuln``:

* Deny by default: every route lives on a router whose dependency authenticates; admin routes
  live on a router whose dependency also requires the ``admin`` role. A new route cannot forget it.
* Object-level check: an invoice is found by ``(id, owner)``; someone else's id answers 404, the
  same as an id that does not exist, so ids cannot be enumerated.
* Paths are resolved (``..``, absolute paths and symlinks included) and must stay inside the folder.
* ``PATCH /api/me`` takes an explicit model with one field; ``role`` is rejected with 422.
* Every refusal is logged as one JSON line (``security_event``) so it can be alerted on.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, ConfigDict, Field

log = logging.getLogger("owasp_a01_fixed.security")

INVOICES = {
    1001: {"id": 1001, "owner": "alice", "amount_eur": 120, "iban": "DE00 DEMO 0000 0000 0001"},
    1002: {"id": 1002, "owner": "bob", "amount_eur": 9800, "iban": "DE00 DEMO 0000 0000 0002"},
    1003: {"id": 1003, "owner": "alice", "amount_eur": 45, "iban": "DE00 DEMO 0000 0000 0001"},
    1004: {"id": 1004, "owner": "carol", "amount_eur": 310, "iban": "DE00 DEMO 0000 0000 0003"},
}


class ProfileUpdate(BaseModel):
    """The only fields a user may change about themselves. Anything else is a 422."""

    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=60)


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


def security_event(event: str, user: str | None, request: Request, **fields) -> None:
    log.warning(json.dumps({"security_event": event, "user": user, "method": request.method,
                            "path": request.url.path, **fields}, sort_keys=True))


def safe_path(base: Path, name: str) -> Path | None:
    """The file ``name`` inside ``base``, or None when it would resolve anywhere else."""
    root = base.resolve()
    try:
        target = (root / name).resolve()
    except (ValueError, OSError):  # NUL bytes, symlink loops
        return None
    return target if target.is_relative_to(root) and target != root else None


def create_app(users: dict[str, dict] | None = None, docs_dir: Path | str | None = None) -> FastAPI:
    users = users if users is not None else parse_users(os.environ.get("OWASP_A01_USERS"))
    docs = Path(docs_dir or os.environ.get("OWASP_A01_DOCS", Path(__file__).parent / "docs"))
    invoices = {k: dict(v) for k, v in INVOICES.items()}
    basic = HTTPBasic()

    async def credentials(request: Request) -> HTTPBasicCredentials:
        try:
            return await basic(request)
        except HTTPException:  # no Authorization header, or one that is not Basic
            security_event("authentication_failed", None, request, reason="no_credentials")
            raise

    def current_user(request: Request, creds: HTTPBasicCredentials = Depends(credentials)) -> str:
        user = users.get(creds.username)
        if not user or not secrets.compare_digest(user["password"], creds.password):
            security_event("authentication_failed", creds.username, request, reason="bad_credentials")
            raise HTTPException(401, "bad credentials", headers={"WWW-Authenticate": "Basic"})
        request.state.user = creds.username  # for the 422 handler, which runs outside the route
        return creds.username

    def admin_user(request: Request, me: str = Depends(current_user)) -> str:
        if users[me]["role"] != "admin":
            security_event("access_denied", me, request, reason="role")
            raise HTTPException(403, "admin only")
        return me

    api = APIRouter(prefix="/api", dependencies=[Depends(current_user)])
    admin = APIRouter(dependencies=[Depends(admin_user)])

    @api.get("/invoices/{invoice_id}")
    def invoice(invoice_id: int, request: Request, me: str = Depends(current_user)) -> dict:
        found = invoices.get(invoice_id)
        if not found or (found["owner"] != me and users[me]["role"] != "admin"):
            if found:
                security_event("access_denied", me, request, reason="not_owner", invoice=invoice_id)
            raise HTTPException(404, "no such invoice")  # same answer: no enumeration oracle
        return found

    @api.get("/files")
    def read_file(name: str, request: Request, me: str = Depends(current_user)) -> dict:
        path = safe_path(docs, name)
        if path is None:
            security_event("path_traversal", me, request, name=name)
            raise HTTPException(400, "invalid file name")
        if not path.is_file():
            raise HTTPException(404, "no such file")
        return {"name": name, "content": path.read_text(encoding="utf-8")}

    @api.get("/me")
    def whoami(me: str = Depends(current_user)) -> dict:
        return {"name": me, "role": users[me]["role"], "display_name": users[me]["display_name"]}

    @api.patch("/me")
    def update_me(body: ProfileUpdate, me: str = Depends(current_user)) -> dict:
        users[me]["display_name"] = body.display_name
        return whoami(me)

    @admin.get("/admin/report")
    def admin_report() -> dict:
        return {"users": [{"name": n, "role": u["role"]} for n, u in sorted(users.items())],
                "revenue_eur": sum(i["amount_eur"] for i in invoices.values())}

    @admin.delete("/api/users/{name}")
    def delete_user(name: str, me: str = Depends(admin_user)) -> dict:
        if name not in users:
            raise HTTPException(404, "no such user")
        del users[name]
        return {"deleted": name, "by": me}

    app = FastAPI(title="A01 fixed")

    @app.exception_handler(RequestValidationError)
    async def invalid_body(request: Request, exc: RequestValidationError):
        refused = sorted(str(e["loc"][-1]) for e in exc.errors() if e["type"] == "extra_forbidden")
        if refused:
            security_event("mass_assignment", getattr(request.state, "user", None), request,
                           reason="forbidden_field", fields=",".join(refused))
        return await request_validation_exception_handler(request, exc)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    app.include_router(api)
    app.include_router(admin)
    return app


app = create_app()
