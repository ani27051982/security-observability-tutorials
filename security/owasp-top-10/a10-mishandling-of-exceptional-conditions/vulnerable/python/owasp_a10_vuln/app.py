"""A reports service whose error paths were never designed: they fail open, leak, leak again, and half-commit.

Author: Animesh Kumar Dubey

Deliberately vulnerable: binds to 127.0.0.1 and only runs inside the tests.

1. Fail open: the token check calls an introspection service; if that call throws (service down,
   timeout, bad JSON) the request is let through, and a reply without ``active`` counts as active.
2. Leaky errors: every unhandled exception is returned to the client with its message and
   traceback, which here includes the database DSN with its password and the source code.
3. Resource exhaustion on errors: a pool of 5 renderer slots is released only on the success path,
   so 5 malformed requests take the service down for everyone.
4. Partial transactions: a transfer debits, commits, then fails on the credit: the money is gone.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import traceback

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

# Fake, test-only connection string: it shows what an exception message can carry.
DSN = "postgresql://reports:dev-only-not-a-secret@db.internal:5432/reports"
POOL_SIZE = 5
log = logging.getLogger("a10.vulnerable")


class Pool:
    """A fixed number of renderer slots (think database connections); no waiting, no event-loop binding."""

    def __init__(self, size: int):
        self.size, self.in_use = size, 0

    def acquire(self) -> None:
        if self.in_use >= self.size:
            raise HTTPException(503, "renderer pool exhausted")
        self.in_use += 1

    def release(self) -> None:
        self.in_use -= 1


class TransferIn(BaseModel):
    source: str
    target: str
    amount: int


def create_app(auth_url: str = "http://127.0.0.1:9/introspect", transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    app = FastAPI(title="A10 reports (vulnerable)")
    pool = Pool(POOL_SIZE)
    db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)  # autocommit
    db.executescript("CREATE TABLE accounts (name TEXT PRIMARY KEY, balance INTEGER NOT NULL);"
                     "INSERT INTO accounts VALUES ('alice', 1000), ('bob', 1000);")
    app.state.db, app.state.pool = db, pool

    @app.exception_handler(Exception)
    async def debug_errors(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"error": str(exc), "type": type(exc).__name__,
                                                      "trace": traceback.format_exc()})

    async def authorize(token: str) -> None:
        try:
            async with httpx.AsyncClient(transport=transport, timeout=2.0) as client:
                reply = (await client.post(auth_url, data={"token": token})).json()
            active = reply.get("active", True)  # no field, no problem
        except Exception as e:  # down, timeout, garbage: "do not block users because of an outage"
            log.warning("introspection failed (%s), allowing request", e)
            active = True
        if not active:
            raise HTTPException(401, "token is not active")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/reports/{report_id}")
    async def report(report_id: int, authorization: str = Header("")) -> dict:
        await authorize(authorization.removeprefix("Bearer "))
        return {"id": report_id, "title": f"Quarterly report {report_id}", "revenue": 1_250_000}

    @app.post("/imports")
    async def import_report(request: Request) -> dict:
        body = await request.json()
        if "rows" not in body:
            raise RuntimeError(f"import failed: could not reach {DSN} for {body}")  # message carries the DSN
        return {"imported": len(body["rows"])}

    @app.get("/render/{report_id}")
    async def render(report_id: str) -> dict:
        pool.acquire()
        page_count = int(report_id)  # ValueError for "abc": the slot below is never released
        pool.release()
        return {"id": page_count, "pages": 3}

    @app.post("/transfer")
    async def transfer(body: TransferIn) -> dict:
        db.execute("UPDATE accounts SET balance = balance - ? WHERE name = ?", (body.amount, body.source))
        if db.execute("UPDATE accounts SET balance = balance + ? WHERE name = ?", (body.amount, body.target)).rowcount != 1:
            raise LookupError(f"unknown account {body.target}")  # the debit is already committed
        return {"status": "done"}

    @app.get("/accounts")
    async def accounts() -> dict:  # async like transfer: one thread uses the shared connection
        return dict(db.execute("SELECT name, balance FROM accounts ORDER BY name").fetchall())

    return app


app = create_app(auth_url=os.environ.get("A10_AUTH_URL", "http://127.0.0.1:9/introspect"))
