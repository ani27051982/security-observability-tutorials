"""Records every A06 attack against both shops and compares the outcome table with golden/.

Author: Animesh Kumar Dubey

The table is the lesson's summary: status codes, balances and payouts per attack and side.
A change to either app that changes an outcome shows up here as a diff.
"""

import asyncio

import httpx
from fastapi.testclient import TestClient
from testkit import golden

import owasp_a06_fixed.app as fixed_app
import owasp_a06_vuln.app as vuln_app

FACTORIES = {"vulnerable": vuln_app.create_app, "fixed": fixed_app.create_app}


def negative_quantity(c):
    r = c.post("/orders", json={"user": "alice", "sku": "book", "quantity": -5})
    paid = c.post(f"/orders/{r.json()['id']}/pay").status_code if r.status_code == 201 else None
    return {"order": r.status_code, "pay": paid, "balance": c.get("/wallets/alice").json()["balance"]}


def coupon_reuse(c):
    codes = [c.post("/orders", json={"user": "alice", "sku": "book", "quantity": 1, "coupon": "WELCOME20"}).status_code
             for _ in range(3)]
    return {"statuses": codes}


def ship_unpaid(c):
    oid = c.post("/orders", json={"user": "alice", "sku": "pen", "quantity": 1}).json()["id"]
    r = c.post(f"/orders/{oid}/ship")
    return {"ship": r.status_code, "balance": c.get("/wallets/alice").json()["balance"]}


def no_daily_limit(c):
    codes = [c.post("/wallet/withdraw", json={"user": "alice", "amount": 3_000}).status_code for _ in range(3)]
    return {"statuses": codes, "balance": c.get("/wallets/alice").json()["balance"]}


def race(factory):
    async def run():
        transport = httpx.ASGITransport(app=factory(payout_delay=0.01))
        async with httpx.AsyncClient(transport=transport, base_url="http://shop") as client:
            rs = await asyncio.gather(*[client.post("/wallet/withdraw", json={"user": "bob", "amount": 4_000})
                                        for _ in range(10)])
            paid = sum((await client.get("/payouts/bob")).json()["payouts"])
            left = (await client.get("/wallets/bob")).json()["balance"]
        return {"accepted": sum(r.status_code == 200 for r in rs), "paid_out": paid, "wallet": left}

    return asyncio.run(run())


def test_attack_matrix_matches_golden():
    matrix = {}
    for side, factory in FACTORIES.items():
        for name, attack in [("negative_quantity", negative_quantity), ("coupon_reuse", coupon_reuse),
                             ("ship_unpaid", ship_unpaid), ("no_daily_limit", no_daily_limit)]:
            matrix.setdefault(name, {})[side] = attack(TestClient(factory(payout_delay=0)))
        matrix.setdefault("withdraw_race_10x4000", {})[side] = race(factory)
    golden(__file__, "attack_matrix.json", matrix)
