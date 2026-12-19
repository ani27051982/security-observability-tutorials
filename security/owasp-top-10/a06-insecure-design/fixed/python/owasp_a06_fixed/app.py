"""The same shop with its business rules in the design: types, constraints, one conditional write.

Author: Animesh Kumar Dubey

Each abuse case from ``docs/threat-model.md`` has one control, and each control sits where it
cannot be skipped:

1. ``quantity`` is 1..10 and ``amount`` is > 0 in the request type (422 before any code runs),
   and the database refuses a negative balance (``CHECK (balance >= 0)``);
2. coupon redemptions are rows with a primary key on (user, coupon): the second insert fails;
3. a withdrawal is one conditional ``UPDATE ... WHERE balance >= :amount``: the check and the
   write are a single statement, so concurrent requests cannot both pass. The payout runs after
   the money is reserved, and a failed payout puts it back;
4. a daily withdrawal limit (5,000 cents) is part of the same ``WHERE`` clause;
5. the order workflow is a state machine: ``UPDATE orders SET status = 'paid' WHERE status = 'created'``
   is a compare-and-set, so ship-before-pay and pay-twice affect zero rows and return 409.

SQLite stands in for the shop's database; the SQL is the same on PostgreSQL. All handlers are
``async def`` so they share one connection on the event loop thread.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import sqlite3
from typing import Awaitable, Callable

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

CATALOG = {"book": 1500, "pen": 200}
COUPONS = {"WELCOME20": 20}
START_BALANCE = 10_000
MAX_QUANTITY = 10
DAILY_WITHDRAW_LIMIT = 5_000

SCHEMA = """
CREATE TABLE wallets (owner TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK (balance >= 0),
                      limit_day TEXT NOT NULL DEFAULT '', withdrawn INTEGER NOT NULL DEFAULT 0);
CREATE TABLE orders (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, total INTEGER NOT NULL CHECK (total > 0),
                     status TEXT NOT NULL CHECK (status IN ('created', 'paid', 'shipped')));
CREATE TABLE redemptions (owner TEXT NOT NULL, coupon TEXT NOT NULL, order_id INTEGER NOT NULL,
                          PRIMARY KEY (owner, coupon));
CREATE TABLE payouts (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, amount INTEGER NOT NULL);
"""

# One statement checks the balance and the daily limit and writes the new values.
RESERVE = """
UPDATE wallets
   SET balance = balance - :amount,
       withdrawn = CASE WHEN limit_day = :day THEN withdrawn + :amount ELSE :amount END,
       limit_day = :day
 WHERE owner = :user
   AND balance >= :amount
   AND (CASE WHEN limit_day = :day THEN withdrawn ELSE 0 END) + :amount <= :limit
"""


class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: str
    sku: str
    quantity: int = Field(ge=1, le=MAX_QUANTITY)
    coupon: str | None = None


class WithdrawIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: str
    amount: int = Field(gt=0)


Clock = Callable[[], dt.datetime]
Payout = Callable[[str, int], Awaitable[None]]


def create_app(payout_delay: float = 0.02, clock: Clock | None = None, payout: Payout | None = None) -> FastAPI:
    app = FastAPI(title="A06 shop (fixed)")
    db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    db.executemany("INSERT INTO wallets (owner, balance) VALUES (?, ?)", [("alice", START_BALANCE), ("bob", START_BALANCE)])
    app.state.db = db
    now = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    async def default_payout(user: str, amount: int) -> None:
        await asyncio.sleep(payout_delay)

    send_payout = payout or default_payout

    def balance(user: str) -> int:
        row = db.execute("SELECT balance FROM wallets WHERE owner = ?", (user,)).fetchone()
        if row is None:
            raise HTTPException(404, "unknown user")
        return row["balance"]

    def order_row(order_id: int) -> dict:
        row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "unknown order")
        o = dict(row)
        o["user"] = o.pop("owner")
        return o

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/wallets/{user}")
    async def get_wallet(user: str) -> dict:
        return {"user": user, "balance": balance(user)}

    @app.post("/orders", status_code=201)
    async def create_order(body: OrderIn) -> dict:
        balance(body.user)
        if body.sku not in CATALOG:
            raise HTTPException(404, "unknown sku")
        if body.coupon and body.coupon not in COUPONS:
            raise HTTPException(400, "unknown coupon")
        total = CATALOG[body.sku] * body.quantity
        if body.coupon:
            total -= total * COUPONS[body.coupon] // 100
        db.execute("BEGIN IMMEDIATE")
        try:
            cur = db.execute("INSERT INTO orders (owner, total, status) VALUES (?, ?, 'created')", (body.user, total))
            if body.coupon:
                db.execute("INSERT INTO redemptions VALUES (?, ?, ?)", (body.user, body.coupon, cur.lastrowid))
            db.execute("COMMIT")
        except sqlite3.IntegrityError:
            db.execute("ROLLBACK")
            raise HTTPException(409, "coupon already used")
        return order_row(cur.lastrowid)

    def transition(order_id: int, src: str, dst: str) -> None:
        if db.execute("UPDATE orders SET status = ? WHERE id = ? AND status = ?", (dst, order_id, src)).rowcount != 1:
            raise HTTPException(409, f"order is {order_row(order_id)['status']}, expected {src}")

    @app.post("/orders/{order_id}/pay")
    async def pay(order_id: int) -> dict:
        o = order_row(order_id)
        db.execute("BEGIN IMMEDIATE")
        try:
            transition(order_id, "created", "paid")
            debit = db.execute("UPDATE wallets SET balance = balance - ? WHERE owner = ? AND balance >= ?",
                               (o["total"], o["user"], o["total"]))
            if debit.rowcount != 1:
                raise HTTPException(402, "insufficient funds")
            db.execute("COMMIT")
        except HTTPException:
            db.execute("ROLLBACK")
            raise
        return order_row(order_id)

    @app.post("/orders/{order_id}/ship")
    async def ship(order_id: int) -> dict:
        transition(order_id, "paid", "shipped")
        return order_row(order_id)

    @app.post("/wallet/withdraw")
    async def withdraw(body: WithdrawIn) -> dict:
        current = balance(body.user)
        params = {"amount": body.amount, "user": body.user, "day": now().date().isoformat(),
                  "limit": DAILY_WITHDRAW_LIMIT}
        if db.execute(RESERVE, params).rowcount != 1:  # check and write in one statement: no window
            status, detail = (402, "insufficient funds") if current < body.amount else (429, "daily limit reached")
            raise HTTPException(status, detail)
        try:
            await send_payout(body.user, body.amount)  # money is already reserved; other requests see it
        except Exception:
            db.execute("UPDATE wallets SET balance = balance + :amount, withdrawn = withdrawn - :amount "
                       "WHERE owner = :user", params)  # compensate: the payout never left
            raise HTTPException(502, "payout failed, nothing was taken")
        db.execute("INSERT INTO payouts (owner, amount) VALUES (?, ?)", (body.user, body.amount))
        return {"user": body.user, "balance": balance(body.user)}

    @app.get("/payouts/{user}")
    async def payouts(user: str) -> dict:
        rows = db.execute("SELECT amount FROM payouts WHERE owner = ? ORDER BY id", (user,)).fetchall()
        return {"user": user, "payouts": [r["amount"] for r in rows]}

    return app


app = create_app()
