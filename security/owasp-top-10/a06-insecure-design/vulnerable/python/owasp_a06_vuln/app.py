"""A shop API whose business rules exist only in people's heads (OWASP A06:2025 Insecure Design).

Author: Animesh Kumar Dubey

Deliberately vulnerable: it binds to 127.0.0.1 and only runs inside the tests. Every endpoint
does what a happy-path user story says, and nothing stops an attacker from leaving that path:

1. ``quantity`` and ``amount`` are any integer, so a negative order or withdrawal adds money;
2. the single-use coupon is checked but never marked as used, so it works on every order;
3. ``withdraw`` reads the balance, awaits the payout provider, then writes ``balance - amount``:
   concurrent withdrawals all read the same balance (check-then-act across an ``await``);
4. there is no daily withdrawal limit, so one stolen session empties the wallet in one go;
5. ``ship`` does not look at the order's state, so an unpaid order ships.

Amounts are integer cents. ``user`` comes from the body to keep the lesson on design flaws;
authentication is A07's lesson.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

CATALOG = {"book": 1500, "pen": 200}  # price in cents
COUPONS = {"WELCOME20": 20}  # percent off; the marketing brief says "once per customer"
START_BALANCE = 10_000


class OrderIn(BaseModel):
    user: str
    sku: str
    quantity: int
    coupon: str | None = None


class WithdrawIn(BaseModel):
    user: str
    amount: int


@dataclass
class Shop:
    wallets: dict[str, int] = field(default_factory=lambda: {"alice": START_BALANCE, "bob": START_BALANCE})
    orders: dict[int, dict] = field(default_factory=dict)
    payouts: list[tuple[str, int]] = field(default_factory=list)


def create_app(payout_delay: float = 0.02) -> FastAPI:
    app = FastAPI(title="A06 shop (vulnerable)")
    shop = Shop()
    app.state.shop = shop

    async def pay_out(user: str, amount: int) -> None:
        await asyncio.sleep(payout_delay)  # the bank transfer: real I/O, so other requests run meanwhile
        shop.payouts.append((user, amount))

    def wallet(user: str) -> int:
        if user not in shop.wallets:
            raise HTTPException(404, "unknown user")
        return shop.wallets[user]

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/wallets/{user}")
    def get_wallet(user: str) -> dict:
        return {"user": user, "balance": wallet(user)}

    @app.post("/orders", status_code=201)
    def create_order(body: OrderIn) -> dict:
        wallet(body.user)
        if body.sku not in CATALOG:
            raise HTTPException(404, "unknown sku")
        total = CATALOG[body.sku] * body.quantity  # quantity=-5 gives a negative total
        if body.coupon:
            if body.coupon not in COUPONS:
                raise HTTPException(400, "unknown coupon")
            total -= total * COUPONS[body.coupon] // 100  # checked, never recorded as used
        order_id = len(shop.orders) + 1
        shop.orders[order_id] = {"id": order_id, "user": body.user, "total": total, "status": "created"}
        return shop.orders[order_id]

    def order(order_id: int) -> dict:
        if order_id not in shop.orders:
            raise HTTPException(404, "unknown order")
        return shop.orders[order_id]

    @app.post("/orders/{order_id}/pay")
    def pay(order_id: int) -> dict:
        o = order(order_id)
        if wallet(o["user"]) < o["total"]:
            raise HTTPException(402, "insufficient funds")
        shop.wallets[o["user"]] -= o["total"]  # a negative total credits the wallet
        o["status"] = "paid"
        return o

    @app.post("/orders/{order_id}/ship")
    def ship(order_id: int) -> dict:
        o = order(order_id)
        o["status"] = "shipped"  # no look at whether it was paid
        return o

    @app.post("/wallet/withdraw")
    async def withdraw(body: WithdrawIn) -> dict:
        balance = wallet(body.user)  # 1. read
        if balance < body.amount:  # 2. check
            raise HTTPException(402, "insufficient funds")
        await pay_out(body.user, body.amount)  # 3. other requests run here and read the same balance
        shop.wallets[body.user] = balance - body.amount  # 4. write a value computed from a stale read
        return {"user": body.user, "balance": shop.wallets[body.user]}

    @app.get("/payouts/{user}")
    def payouts(user: str) -> dict:
        return {"user": user, "payouts": [amount for who, amount in shop.payouts if who == user]}

    return app


app = create_app()
