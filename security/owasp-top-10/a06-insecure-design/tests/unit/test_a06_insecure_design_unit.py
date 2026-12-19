"""Exploit tests for A06 Insecure Design: each attack works on vulnerable/ and is refused by fixed/.

Author: Animesh Kumar Dubey
"""

import asyncio
import datetime as dt

import httpx
import pytest
from fastapi.testclient import TestClient

import owasp_a06_fixed.app as fixed_app
import owasp_a06_vuln.app as vuln_app


@pytest.fixture
def vuln():
    return TestClient(vuln_app.create_app(payout_delay=0))


@pytest.fixture
def fixed():
    return TestClient(fixed_app.create_app(payout_delay=0))


def balance(client, user="alice"):
    return client.get(f"/wallets/{user}").json()["balance"]


def order(client, **body):
    return client.post("/orders", json={"user": "alice", "sku": "book", "quantity": 1, **body})


# --- 1. negative quantity and negative amount -------------------------------------------
def test_negative_quantity_credits_the_wallet_on_vulnerable(vuln):
    o = order(vuln, quantity=-5).json()
    assert o["total"] == -7500
    assert vuln.post(f"/orders/{o['id']}/pay").status_code == 200
    assert balance(vuln) == 17_500  # paid -75.00, so the wallet grew by 75.00


def test_negative_withdrawal_is_a_deposit_on_vulnerable(vuln):
    assert vuln.post("/wallet/withdraw", json={"user": "alice", "amount": -50_000}).status_code == 200
    assert balance(vuln) == 60_000


@pytest.mark.parametrize("quantity", [-5, 0, 11, 1_000_000])
def test_quantity_outside_1_to_10_is_rejected_by_fixed(fixed, quantity):
    r = order(fixed, quantity=quantity)
    assert r.status_code == 422
    assert balance(fixed) == 10_000


def test_negative_withdrawal_is_rejected_by_fixed(fixed):
    assert fixed.post("/wallet/withdraw", json={"user": "alice", "amount": -50_000}).status_code == 422
    assert balance(fixed) == 10_000


def test_unknown_fields_are_rejected_by_fixed(fixed):
    assert order(fixed, discount_percent=100).status_code == 422


def test_database_refuses_a_negative_balance_even_if_code_forgets(fixed):
    db = fixed.app.state.db
    with pytest.raises(Exception, match="CHECK constraint failed"):
        db.execute("UPDATE wallets SET balance = -1 WHERE owner = 'alice'")


# --- 2. single-use coupon ----------------------------------------------------------------
def test_coupon_works_on_every_order_on_vulnerable(vuln):
    totals = [order(vuln, coupon="WELCOME20").json()["total"] for _ in range(5)]
    assert totals == [1200] * 5


def test_coupon_works_once_per_user_on_fixed(fixed):
    first = order(fixed, coupon="WELCOME20")
    assert first.status_code == 201 and first.json()["total"] == 1200
    again = order(fixed, coupon="WELCOME20")
    assert again.status_code == 409 and again.json()["detail"] == "coupon already used"
    # the failed order left nothing behind: one order, one redemption
    db = fixed.app.state.db
    assert db.execute("SELECT count(*) FROM orders").fetchone()[0] == 1
    assert order(fixed, coupon="WELCOME20", user="bob").status_code == 201  # bob has his own


@pytest.mark.parametrize("client", ["vuln", "fixed"])
def test_unknown_coupon_sku_user_and_order_are_errors(client, request):
    c = request.getfixturevalue(client)
    assert order(c, coupon="FREE100").status_code == 400
    assert order(c, sku="laptop").status_code == 404
    assert order(c, user="mallory").status_code == 404
    assert c.post("/orders/99/pay").status_code == 404
    assert c.get("/wallets/mallory").status_code == 404
    assert c.get("/healthz").json() == {"status": "ok"}


# --- 3. race on the balance ----------------------------------------------------------------
async def _ten_withdrawals(app, amount=4_000):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://shop") as client:
        rs = await asyncio.gather(*[client.post("/wallet/withdraw", json={"user": "bob", "amount": amount})
                                    for _ in range(10)])
        payouts = (await client.get("/payouts/bob")).json()["payouts"]
        wallet = (await client.get("/wallets/bob")).json()["balance"]
    return sorted(r.status_code for r in rs), payouts, wallet


def test_ten_concurrent_withdrawals_pay_out_four_times_the_balance_on_vulnerable():
    statuses, payouts, wallet = asyncio.run(_ten_withdrawals(vuln_app.create_app(payout_delay=0.01)))
    assert statuses == [200] * 10
    assert sum(payouts) == 40_000  # 400.00 left a wallet that held 100.00
    assert wallet == 6_000  # and the wallet still shows 60.00: the books do not even balance


def test_ten_concurrent_withdrawals_pay_out_at_most_the_daily_limit_on_fixed():
    statuses, payouts, wallet = asyncio.run(_ten_withdrawals(fixed_app.create_app(payout_delay=0.01)))
    assert statuses.count(200) == 1 and statuses.count(429) == 9  # 4,000 fits under 5,000 once
    assert payouts == [4_000] and wallet == 6_000


def test_insufficient_funds_on_both(vuln, fixed):
    for c in (vuln, fixed):
        r = c.post("/wallet/withdraw", json={"user": "alice", "amount": 10_001})
        assert r.status_code == 402


# --- 4. daily limit --------------------------------------------------------------------------
def test_no_daily_limit_on_vulnerable(vuln):
    for _ in range(3):
        assert vuln.post("/wallet/withdraw", json={"user": "alice", "amount": 3_000}).status_code == 200
    assert balance(vuln) == 1_000


def test_daily_limit_resets_the_next_day_on_fixed():
    day = [dt.datetime(2026, 3, 1, 12, tzinfo=dt.timezone.utc)]
    c = TestClient(fixed_app.create_app(payout_delay=0, clock=lambda: day[0]))
    w = lambda amount: c.post("/wallet/withdraw", json={"user": "alice", "amount": amount})  # noqa: E731
    assert w(3_000).status_code == 200
    r = w(3_000)
    assert r.status_code == 429 and r.json()["detail"] == "daily limit reached"
    assert w(2_000).status_code == 200  # exactly at the limit
    day[0] += dt.timedelta(days=1)
    assert w(3_000).status_code == 200
    assert balance(c) == 2_000


def test_failed_payout_puts_the_money_back_on_fixed():
    async def bank_down(user, amount):
        raise ConnectionError("bank unavailable")

    c = TestClient(fixed_app.create_app(payout=bank_down))
    r = c.post("/wallet/withdraw", json={"user": "alice", "amount": 1_000})
    assert r.status_code == 502
    assert balance(c) == 10_000
    assert c.post("/wallet/withdraw", json={"user": "alice", "amount": 5_000}).status_code == 502  # limit not used up
    assert c.get("/payouts/alice").json()["payouts"] == []


# --- 5. workflow steps -------------------------------------------------------------------
def test_unpaid_order_ships_on_vulnerable(vuln):
    o = order(vuln).json()
    assert vuln.post(f"/orders/{o['id']}/ship").json()["status"] == "shipped"
    assert balance(vuln) == 10_000  # a book left the warehouse and nobody paid


def test_order_is_a_state_machine_on_fixed(fixed):
    o = order(fixed).json()
    r = fixed.post(f"/orders/{o['id']}/ship")
    assert r.status_code == 409 and r.json()["detail"] == "order is created, expected paid"
    assert fixed.post(f"/orders/{o['id']}/pay").json()["status"] == "paid"
    assert fixed.post(f"/orders/{o['id']}/pay").status_code == 409  # pay twice: no second debit
    assert fixed.post(f"/orders/{o['id']}/ship").json()["status"] == "shipped"
    assert balance(fixed) == 8_500
    assert fixed.post("/orders/99/ship").status_code == 404


def test_paying_without_funds_rolls_back_the_state_change_on_fixed(fixed):
    o = order(fixed, quantity=10).json()  # 150.00, wallet holds 100.00
    assert fixed.post(f"/orders/{o['id']}/pay").status_code == 402
    assert fixed.post(f"/orders/{o['id']}/ship").json()["detail"] == "order is created, expected paid"
    assert balance(fixed) == 10_000


def test_vulnerable_pay_refuses_only_a_plain_overdraft(vuln):
    o = order(vuln, quantity=10).json()
    assert vuln.post(f"/orders/{o['id']}/pay").status_code == 402
    assert vuln.post("/orders/42/ship").status_code == 404
