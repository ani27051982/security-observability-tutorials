"""HTTP: the same invoice endpoints twice, under /vulnerable and /fixed.

Author: Animesh Kumar Dubey

Vulnerable (authenticated, not authorized):

* ``GET /vulnerable/invoices/{id}`` returns any invoice;
* ``GET /vulnerable/invoices?owner_id=2`` trusts the client to say whose invoices it wants;
* ``GET /vulnerable/invoices/by-ref/{uuid}``: random ids do not help once a link leaks;
* ``PATCH /vulnerable/invoices/{id}`` changes anyone's invoice.

Fixed: the owner always comes from the token, ownership is part of the query, and "not yours"
is a 404 exactly like "does not exist".
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .store import Store, User

DbId = Annotated[int, Field(ge=-2**63, le=2**63 - 1)]  # what a database column can hold; anything else is a 422


class Login(BaseModel):
    user: str


class StatusChange(BaseModel):
    status: str


def create_app(store: Store | None = None) -> FastAPI:
    store = store or Store()
    app = FastAPI(title="BOLA / IDOR")
    app.state.store = store

    def current_user(authorization: str = Header(default="")) -> User:
        user = store.user_for(authorization.removeprefix("Bearer "))
        if user is None:
            raise HTTPException(401, "unauthenticated")
        return user

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/login")
    def login(req: Login) -> dict:
        token = store.login(req.user)
        if token is None:
            raise HTTPException(401, "unknown user")
        return {"token": token}

    # ------------------------------------------------------------ vulnerable
    @app.get("/vulnerable/invoices")
    def v_list(owner_id: DbId, user: User = Depends(current_user)) -> list[dict]:
        return store.invoices_of(owner_id)

    @app.get("/vulnerable/invoices/by-ref/{public_id}")
    def v_by_ref(public_id: str, user: User = Depends(current_user)) -> dict:
        inv = store.invoice_by_public_id(public_id)
        if inv is None:
            raise HTTPException(404, "not found")
        return inv

    @app.get("/vulnerable/invoices/{invoice_id}")
    def v_get(invoice_id: DbId, user: User = Depends(current_user)) -> dict:
        inv = store.invoice_by_id(invoice_id)
        if inv is None:
            raise HTTPException(404, "not found")
        return inv

    @app.patch("/vulnerable/invoices/{invoice_id}")
    def v_patch(invoice_id: DbId, change: StatusChange, user: User = Depends(current_user)) -> dict:
        if not store.set_status(invoice_id, change.status):
            raise HTTPException(404, "not found")
        return {"id": invoice_id, "status": change.status}

    # ------------------------------------------------------------ fixed
    @app.get("/fixed/invoices")
    def f_list(user: User = Depends(current_user)) -> list[dict]:
        return store.invoices_of(user.id)

    @app.get("/fixed/invoices/{invoice_id}")
    def f_get(invoice_id: DbId, user: User = Depends(current_user)) -> dict:
        inv = store.invoice_for(user, invoice_id)
        if inv is None:
            raise HTTPException(404, "not found")
        return inv

    @app.patch("/fixed/invoices/{invoice_id}")
    def f_patch(invoice_id: DbId, change: StatusChange, user: User = Depends(current_user)) -> dict:
        if not store.set_status_for(user, invoice_id, change.status):
            raise HTTPException(404, "not found")
        return {"id": invoice_id, "status": change.status}

    return app


app = create_app()
