"""The same shop with its business rules in the design: types, constraints, one conditional write.

Author: Animesh Kumar Dubey

Each abuse case from ``docs/threat-model.md`` has one control, and each control sits where it
cannot be skipped:

1. ``quantity`` is 1..10 and ``amount`` is > 0 in the request type (422 before any code runs),
   and the database refuses a negative balance (``CHECK (balance >= 0)``);
2. coupon redemptions are rows with a primary key on (user, coupon): the second insert fails;
3. a withdrawal is one conditional ``UPDATE ... WHERE balance >= :amount``: the check and the
   write are a single statement, so concurrent requests cannot both pass. The payout runs after
   the money is reserved, under a reference written in the same transaction. Only a definite
   refusal by the bank puts the money back; after a timeout nobody knows whether the bank paid,
   so the payout stays ``pending``, the money stays held, and ``settle_pending`` asks the bank
   again with the same reference;
4. a daily withdrawal limit (5,000 cents) is part of the same ``WHERE`` clause;
5. the order workflow is a state machine: ``UPDATE orders SET status = 'paid' WHERE status = 'created'``
   is a compare-and-set, so ship-before-pay and pay-twice affect zero rows and return 409.

SQLite stands in for the shop's database; the SQL is the same on PostgreSQL. All handlers are
``async def`` so they share one connection on the event loop thread.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import logging
import sqlite3
import uuid
from typing import Annotated, AsyncIterator, Awaitable, Callable

from fastapi import FastAPI, HTTPException, Path, Response
from pydantic import BaseModel, ConfigDict, Field

CATALOG = {"book": 1500, "pen": 200}
COUPONS = {"WELCOME20": 20}
START_BALANCE = 10_000
MAX_QUANTITY = 10
DAILY_WITHDRAW_LIMIT = 5_000
MAX_INT = 2**63 - 1  # the largest number a database column holds; without a limit a longer one is a 500
ASK_AGAIN_AFTER = 30  # seconds: longer than one bank call can take, so the first call is over
ASK_AGAIN_UNTIL = 23 * 3600  # banks forget a reference (Stripe: after 24 h at the earliest) and would pay again

log = logging.getLogger("shop.payouts")

SCHEMA = """
CREATE TABLE wallets (owner TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK (balance >= 0),
                      limit_day TEXT NOT NULL DEFAULT '', withdrawn INTEGER NOT NULL DEFAULT 0);
CREATE TABLE orders (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, total INTEGER NOT NULL CHECK (total > 0),
                     status TEXT NOT NULL CHECK (status IN ('created', 'paid', 'shipped')));
CREATE TABLE redemptions (owner TEXT NOT NULL, coupon TEXT NOT NULL, order_id INTEGER NOT NULL,
                          PRIMARY KEY (owner, coupon));
CREATE TABLE payouts (id INTEGER PRIMARY KEY, ref TEXT NOT NULL UNIQUE, owner TEXT NOT NULL,
                      amount INTEGER NOT NULL, limit_day TEXT NOT NULL, created INTEGER NOT NULL,
                      status TEXT NOT NULL CHECK (status IN ('pending', 'paid', 'refused')));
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

# Gives a refused payout back; the allowance too, unless the wallet is already counting a later day.
REFUND = """
UPDATE wallets
   SET balance = balance + :amount,
       withdrawn = CASE WHEN limit_day = :day THEN withdrawn - :amount ELSE withdrawn END
 WHERE owner = :user
"""


class PayoutRefused(Exception):
    """The bank said no to this reference, for good. The only answer that gives the money back."""


class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: str
    sku: str
    quantity: int = Field(ge=1, le=MAX_QUANTITY)
    coupon: str | None = None


class WithdrawIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: str
    amount: int = Field(gt=0, le=MAX_INT)


OrderId = Annotated[int, Path(ge=-MAX_INT, le=MAX_INT)]
Clock = Callable[[], dt.datetime]
# payout(ref, user, amount): returning means paid, PayoutRefused means never paid, any other exception
# means nobody knows. ``ref`` is the idempotency key: the bank pays one ref at most once.
Payout = Callable[[str, str, int], Awaitable[None]]


def create_app(payout_delay: float = 0.02, clock: Clock | None = None, payout: Payout | None = None,
               settle_every: float = 30.0) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        settler = asyncio.create_task(settle_forever())
        yield
        settler.cancel()

    app = FastAPI(title="A06 shop (fixed)", lifespan=lifespan)
    db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    db.executemany("INSERT INTO wallets (owner, balance) VALUES (?, ?)", [("alice", START_BALANCE), ("bob", START_BALANCE)])
    app.state.db = db
    now = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    async def default_payout(ref: str, user: str, amount: int) -> None:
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
    async def pay(order_id: OrderId) -> dict:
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
    async def ship(order_id: OrderId) -> dict:
        transition(order_id, "paid", "shipped")
        return order_row(order_id)

    async def settle(ref: str, user: str, amount: int, day: str) -> str:
        """Ask the bank to pay ``ref`` and record its answer. Safe to repeat and to run twice at once."""
        try:
            await send_payout(ref, user, amount)
        except PayoutRefused:
            with db:
                db.execute("BEGIN IMMEDIATE")
                # Compare-and-set: whoever moves the row out of 'pending' refunds, so it happens once.
                if db.execute("UPDATE payouts SET status = 'refused' WHERE ref = ? AND status = 'pending'",
                              (ref,)).rowcount == 1:
                    db.execute(REFUND, {"amount": amount, "user": user, "day": day})
        except Exception as e:  # a timeout, a reset, a 500: the bank may have paid, so the money stays held
            log.warning("payout %s of %d is still pending: %r", ref, amount, e)
        else:
            db.execute("UPDATE payouts SET status = 'paid' WHERE ref = ? AND status = 'pending'", (ref,))
        return db.execute("SELECT status FROM payouts WHERE ref = ?", (ref,)).fetchone()["status"]

    async def settle_pending() -> None:
        """Ask again about every payout without an answer, also one whose process died before the call."""
        t = int(now().timestamp())
        for row in db.execute("SELECT ref, owner, amount, limit_day FROM payouts WHERE status = 'pending' "
                              "AND created BETWEEN ? AND ? ORDER BY id",
                              (t - ASK_AGAIN_UNTIL, t - ASK_AGAIN_AFTER)).fetchall():
            await settle(*row)

    async def settle_forever() -> None:
        while True:
            await asyncio.sleep(settle_every)
            try:
                await settle_pending()
            except Exception:  # one bad round must not leave held money unsettled for ever
                log.exception("settling payouts failed, next round in %s s", settle_every)

    app.state.settle_pending = settle_pending

    @app.post("/wallet/withdraw")
    async def withdraw(body: WithdrawIn, response: Response) -> dict:
        current = balance(body.user)
        ref, at = uuid.uuid4().hex, now()
        day = at.date().isoformat()
        with db:  # hold the money and write down the payout together: a crash after this loses neither
            db.execute("BEGIN IMMEDIATE")
            if db.execute(RESERVE, {"amount": body.amount, "user": body.user, "day": day,
                                    "limit": DAILY_WITHDRAW_LIMIT}).rowcount != 1:  # check and write: no window
                status, detail = (402, "insufficient funds") if current < body.amount else (429, "daily limit reached")
                raise HTTPException(status, detail)
            db.execute("INSERT INTO payouts (ref, owner, amount, limit_day, created, status) "
                       "VALUES (?, ?, ?, ?, ?, 'pending')", (ref, body.user, body.amount, day, int(at.timestamp())))
        outcome = await settle(ref, body.user, body.amount, day)
        if outcome == "refused":
            raise HTTPException(502, "payout refused, nothing was taken")
        response.status_code = 200 if outcome == "paid" else 202  # 202: taken, and the bank has not confirmed yet
        return {"user": body.user, "balance": balance(body.user), "payout": outcome}

    @app.get("/payouts/{user}")
    async def payouts(user: str) -> dict:
        def amounts(status: str) -> list[int]:
            return [r["amount"] for r in db.execute("SELECT amount FROM payouts WHERE owner = ? AND status = ? "
                                                    "ORDER BY id", (user, status))]
        return {"user": user, "payouts": amounts("paid"), "pending": amounts("pending")}

    return app


app = create_app()
