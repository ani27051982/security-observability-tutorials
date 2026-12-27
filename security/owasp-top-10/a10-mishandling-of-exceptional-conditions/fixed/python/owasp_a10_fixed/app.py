"""The same reports service with designed error paths: fail closed, generic errors, cleanup, rollback.

Author: Animesh Kumar Dubey

1. Fail closed: anything but a well-formed reply with ``"active": true`` denies the request. An
   unreachable or slow introspection service is a 503 (``Retry-After: 5``), not a pass; the whole
   call has 0.5 s, so a dependency that hangs or drips its reply cannot hold requests either.
2. Generic errors: the client gets ``{"error": "internal error", "incident_id": ...}``; the details
   go to the server log under the same incident id.
3. Cleanup on every path: the renderer slot is released in ``finally``, so an exception releases it too.
4. One transaction: debit and credit commit together or roll back together.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
import uuid

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

DSN = "postgresql://reports:dev-only-not-a-secret@db.internal:5432/reports"
POOL_SIZE = 5
AUTH_SECONDS = 0.5
log = logging.getLogger("a10.fixed")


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
    amount: int = Field(gt=0, le=2**63 - 1)  # what the database column can hold


def create_app(auth_url: str = "http://127.0.0.1:9/introspect", transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    app = FastAPI(title="A10 reports (fixed)")
    pool = Pool(POOL_SIZE)
    db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    db.executescript("CREATE TABLE accounts (name TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK (balance >= 0));"
                     "INSERT INTO accounts VALUES ('alice', 1000), ('bob', 1000);")
    app.state.db, app.state.pool = db, pool

    @app.exception_handler(Exception)
    async def generic_errors(request: Request, exc: Exception) -> JSONResponse:
        incident = str(uuid.uuid4())
        log.error("incident %s on %s %s", incident, request.method, request.url.path, exc_info=exc)  # details stay here
        return JSONResponse(status_code=500, content={"error": "internal error", "incident_id": incident})

    async def authorize(token: str) -> None:
        try:
            # httpx's own timeout starts again with every read; asyncio.timeout covers the call from start to end
            async with asyncio.timeout(AUTH_SECONDS), httpx.AsyncClient(transport=transport, timeout=AUTH_SECONDS) as client:
                response = await client.post(auth_url, data={"token": token})
                response.raise_for_status()
                reply = response.json()
        except (httpx.HTTPError, TimeoutError, ValueError) as e:
            log.warning("introspection failed (%s), denying request", type(e).__name__)
            raise HTTPException(503, "authorization unavailable", headers={"Retry-After": "5"}) from None
        if not isinstance(reply, dict) or reply.get("active") is not True:  # only an explicit yes is a yes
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
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(422, "the body must be JSON") from None
        if "rows" not in body:
            raise RuntimeError(f"import failed: could not reach {DSN} for {body}")
        return {"imported": len(body["rows"])}

    @app.get("/render/{report_id}")
    async def render(report_id: str) -> dict:
        pool.acquire()
        try:
            return {"id": int(report_id), "pages": 3}
        except ValueError:
            raise HTTPException(422, "report id must be a number") from None
        finally:
            pool.release()  # on every path, including the ones nobody tested

    @app.post("/transfer")
    async def transfer(body: TransferIn) -> dict:  # async: runs on the loop thread, one transaction at a time
        db.execute("BEGIN IMMEDIATE")
        try:
            if db.execute("UPDATE accounts SET balance = balance - ? WHERE name = ?", (body.amount, body.source)).rowcount != 1:
                raise HTTPException(404, "unknown source account")
            if db.execute("UPDATE accounts SET balance = balance + ? WHERE name = ?", (body.amount, body.target)).rowcount != 1:
                raise HTTPException(404, "unknown target account")
            db.execute("COMMIT")
        except sqlite3.IntegrityError:
            db.execute("ROLLBACK")
            raise HTTPException(409, "insufficient funds") from None
        except BaseException:
            db.execute("ROLLBACK")  # any failure, expected or not, undoes the debit
            raise
        return {"status": "done"}

    @app.get("/accounts")
    async def accounts() -> dict:  # async like transfer: one thread uses the shared connection
        return dict(db.execute("SELECT name, balance FROM accounts ORDER BY name").fetchall())

    return app


app = create_app(auth_url=os.environ.get("A10_AUTH_URL", "http://127.0.0.1:9/introspect"))
