"""Exploit tests for A10 Mishandling of Exceptional Conditions: vulnerable/ breaks on its error paths, fixed/ holds.

Author: Animesh Kumar Dubey
"""

import contextlib
import http.server
import logging
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi.testclient import TestClient

import owasp_a10_fixed.app as fixed_app
import owasp_a10_vuln.app as vuln_app

APPS = {"vulnerable": vuln_app, "fixed": fixed_app}


def introspection(behaviour):
    """An httpx transport standing in for the token introspection service."""
    def handler(request: httpx.Request) -> httpx.Response:
        if behaviour == "down":
            raise httpx.ConnectError("connection refused", request=request)
        if behaviour == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        if behaviour == "garbage":
            return httpx.Response(200, text="<html>502 Bad Gateway</html>")
        if behaviour == "error_500":
            return httpx.Response(500, json={"error": "oops"})
        if behaviour == "no_field":
            return httpx.Response(200, json={"scope": "reports"})
        if behaviour == "string_true":
            return httpx.Response(200, json={"active": "false"})
        token = request.content.decode().split("=", 1)[1]
        return httpx.Response(200, json={"active": token == "good-token"})
    return httpx.MockTransport(handler)


def client(side, behaviour="normal"):
    app = APPS[side].create_app(transport=introspection(behaviour))
    return TestClient(app, raise_server_exceptions=False)


def get_report(c, token="stolen-or-expired"):
    return c.get("/reports/7", headers={"Authorization": f"Bearer {token}"})


# --- 1. fail open vs fail closed -----------------------------------------------------------
@pytest.mark.parametrize("behaviour", ["down", "timeout", "garbage", "no_field", "string_true"])
def test_any_introspection_failure_lets_a_bad_token_in_on_vulnerable(behaviour):
    r = get_report(client("vulnerable", behaviour))
    assert r.status_code == 200 and r.json()["revenue"] == 1_250_000


@pytest.mark.parametrize("behaviour,status", [("down", 503), ("timeout", 503), ("garbage", 503), ("error_500", 503),
                                              ("no_field", 401), ("string_true", 401)])
def test_any_introspection_failure_denies_on_fixed(behaviour, status):
    r = get_report(client("fixed", behaviour))
    assert r.status_code == status
    if status == 503:
        assert r.headers["Retry-After"] == "5"


@pytest.mark.parametrize("side", ["vulnerable", "fixed"])
def test_normal_introspection_works_on_both(side):
    c = client(side)
    assert get_report(c, "good-token").status_code == 200
    assert get_report(c, "bad-token").status_code == 401
    assert c.get("/healthz").json() == {"status": "ok"}


def test_unreachable_default_auth_url_fails_open_and_closed_for_real():
    # no mock: the default URL is a closed port on loopback, a real connection error
    assert get_report(TestClient(vuln_app.create_app())).status_code == 200
    assert get_report(TestClient(fixed_app.create_app())).status_code == 503


class Dripping(http.server.BaseHTTPRequestHandler):
    """Answers at once, then sends one byte of the reply every 0.2 s: no single read ever times out."""

    def do_POST(self):
        reply = b'{"active": false}' + b" " * 100
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        with contextlib.suppress(OSError):  # the client hangs up at its limit
            for i in range(len(reply)):
                self.wfile.write(reply[i:i + 1])
                self.wfile.flush()
                time.sleep(0.2)

    def log_message(self, *args):
        pass


def test_a_dripping_dependency_cannot_hold_a_request_on_fixed():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Dripping) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        c = TestClient(fixed_app.create_app(auth_url=f"http://127.0.0.1:{server.server_address[1]}/introspect"))
        started = time.monotonic()
        assert get_report(c).status_code == 503
        assert time.monotonic() - started < 10  # the whole reply would take 23 s
        server.shutdown()


# --- 2. what an error tells the client ---------------------------------------------------------
def test_unhandled_error_leaks_dsn_password_and_source_on_vulnerable():
    r = client("vulnerable").post("/imports", json={"title": "Q3"})
    body = r.json()
    assert r.status_code == 500
    assert "dev-only-not-a-secret@db.internal:5432" in body["error"]  # credentials and an internal host name
    assert "owasp_a10_vuln/app.py" in body["trace"] and 'raise RuntimeError(f"import failed' in body["trace"]


def test_unhandled_error_is_generic_with_an_incident_id_on_fixed(caplog):
    with caplog.at_level(logging.ERROR, logger="a10.fixed"):
        r = client("fixed").post("/imports", json={"title": "Q3"})
    body = r.json()
    assert r.status_code == 500 and set(body) == {"error", "incident_id"} and body["error"] == "internal error"
    assert "secret" not in r.text and "db.internal" not in r.text
    record = next(rec for rec in caplog.records if body["incident_id"] in rec.getMessage())
    assert "dev-only-not-a-secret" in str(record.exc_info[1])  # the operator still gets everything


@pytest.mark.parametrize("side", ["vulnerable", "fixed"])
def test_valid_import_works_on_both(side):
    assert client(side).post("/imports", json={"rows": [1, 2]}).json() == {"imported": 2}


def test_a_malformed_request_is_the_clients_error_on_fixed():
    c = client("fixed")
    assert c.post("/imports", content=b"{not json").status_code == 422
    assert c.post("/transfer", json={"source": "alice", "target": "bob", "amount": 10**30}).status_code == 422
    assert c.get("/reports/abc").status_code == 422


# --- 3. resource exhaustion on the error path --------------------------------------------------
def test_five_bad_requests_exhaust_the_pool_for_everyone_on_vulnerable():
    c = client("vulnerable")
    assert c.get("/render/1").status_code == 200
    assert [c.get("/render/abc").status_code for _ in range(5)] == [500] * 5
    assert c.get("/render/1").status_code == 503  # a good request from someone else
    assert c.get("/render/2").json()["detail"] == "renderer pool exhausted"


def test_bad_requests_release_their_slot_on_fixed():
    c = client("fixed")
    assert [c.get("/render/abc").status_code for _ in range(50)] == [422] * 50
    assert c.get("/render/1").json() == {"id": 1, "pages": 3}
    assert c.app.state.pool.in_use == 0  # every slot is back


def test_fixed_still_answers_503_when_the_pool_is_genuinely_busy():
    c = client("fixed")
    c.app.state.pool.in_use = fixed_app.POOL_SIZE  # five slow renders in flight
    assert c.get("/render/1").status_code == 503


# --- 4. partial transactions ----------------------------------------------------------------
def test_failed_credit_loses_the_money_on_vulnerable():
    c = client("vulnerable")
    r = c.post("/transfer", json={"source": "alice", "target": "carol", "amount": 300})
    assert r.status_code == 500
    assert c.get("/accounts").json() == {"alice": 700, "bob": 1000}  # 300 left alice and arrived nowhere


def test_failed_credit_rolls_back_on_fixed():
    c = client("fixed")
    r = c.post("/transfer", json={"source": "alice", "target": "carol", "amount": 300})
    assert r.status_code == 404 and r.json()["detail"] == "unknown target account"
    assert c.get("/accounts").json() == {"alice": 1000, "bob": 1000}


@pytest.mark.parametrize("body,status,detail", [
    ({"source": "mallory", "target": "bob", "amount": 300}, 404, "unknown source account"),
    ({"source": "alice", "target": "bob", "amount": 5000}, 409, "insufficient funds"),
])
def test_other_failures_roll_back_on_fixed(body, status, detail):
    c = client("fixed")
    r = c.post("/transfer", json=body)
    assert (r.status_code, r.json()["detail"]) == (status, detail)
    assert c.get("/accounts").json() == {"alice": 1000, "bob": 1000}


def test_unexpected_exception_mid_transfer_rolls_back_on_fixed():
    c = client("fixed")
    real = c.app.state.db
    statements = []

    class FailingOnCredit:
        """Wraps the connection; the second UPDATE (the credit) fails like a full disk would."""

        def execute(self, sql, *args):
            statements.append(sql.split()[0])
            if statements.count("UPDATE") == 2 and sql.startswith("UPDATE"):
                raise sqlite3.OperationalError("disk I/O error")
            return real.execute(sql, *args)

    endpoint = next(r for r in c.app.routes if getattr(r, "path", "") == "/transfer").endpoint
    cell = next(cl for cl in endpoint.__closure__ if cl.cell_contents is real)  # the handler's `db`
    cell.cell_contents = FailingOnCredit()
    try:
        r = c.post("/transfer", json={"source": "alice", "target": "bob", "amount": 300})
    finally:
        cell.cell_contents = real
    assert r.status_code == 500 and r.json()["error"] == "internal error"
    assert statements == ["BEGIN", "UPDATE", "UPDATE", "ROLLBACK"]
    assert c.get("/accounts").json() == {"alice": 1000, "bob": 1000}


@pytest.mark.parametrize("side", ["vulnerable", "fixed"])
def test_successful_transfer_on_both(side):
    c = client(side)
    assert c.post("/transfer", json={"source": "alice", "target": "bob", "amount": 300}).json() == {"status": "done"}
    assert c.get("/accounts").json() == {"alice": 700, "bob": 1300}


@pytest.mark.parametrize("side", ["vulnerable", "fixed"])
def test_balances_read_during_transfers_are_whole(side):
    c = TestClient(APPS[side].create_app(), raise_server_exceptions=False)
    transfer = {"source": "alice", "target": "bob", "amount": 1}
    threads = set()  # who runs statements on the shared connection: a second thread could land inside a transaction
    c.app.state.db.set_trace_callback(lambda sql: threads.add(threading.get_ident()))

    def call(i: int) -> tuple[int, int]:
        if i % 2:
            return c.post("/transfer", json=transfer).status_code, 2000
        r = c.get("/accounts")
        return r.status_code, sum(r.json().values()) if r.status_code == 200 else 0

    with c, ThreadPoolExecutor(max_workers=8) as pool:
        assert set(pool.map(call, range(1000))) == {(200, 2000)}
    assert len(threads) == 1
