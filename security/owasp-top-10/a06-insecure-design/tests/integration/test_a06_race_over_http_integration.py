"""A06 over real HTTP: both shops run under uvicorn and ten clients withdraw at the same moment.

Author: Animesh Kumar Dubey

The unit tests prove the race in-process; this proves it survives a real server, real sockets
and real client threads, which is how an attacker sends it (a burst from one script).
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from testkit import http, serve_python

LESSON = Path(__file__).resolve().parents[2]


def burst(base, n=10, amount=4_000):
    gate = threading.Barrier(n)

    def one(_):
        gate.wait()  # release every request at once
        return http("POST", f"{base}/wallet/withdraw", {"user": "bob", "amount": amount})[0]

    with ThreadPoolExecutor(n) as pool:
        return sorted(pool.map(one, range(n)))


@pytest.mark.parametrize("side,app,accepted,paid_out", [
    ("vulnerable", "owasp_a06_vuln.app:app", 10, 40_000),
    ("fixed", "owasp_a06_fixed.app:app", 1, 4_000),
])
def test_burst_of_withdrawals_over_http(side, app, accepted, paid_out):
    with serve_python(app, cwd=LESSON / side / "python") as base:
        statuses = burst(base)
        payouts = http("GET", f"{base}/payouts/bob")[1]["payouts"]
        wallet = http("GET", f"{base}/wallets/bob")[1]["balance"]
    assert statuses.count(200) == accepted
    assert sum(payouts) == paid_out
    assert wallet == 6_000


def test_unpaid_order_ships_only_on_vulnerable_over_http():
    outcomes = {}
    for side, app in [("vulnerable", "owasp_a06_vuln.app:app"), ("fixed", "owasp_a06_fixed.app:app")]:
        with serve_python(app, cwd=LESSON / side / "python") as base:
            _, o = http("POST", f"{base}/orders", {"user": "alice", "sku": "book", "quantity": 1})
            outcomes[side] = http("POST", f"{base}/orders/{o['id']}/ship")[0]
    assert outcomes == {"vulnerable": 200, "fixed": 409}
