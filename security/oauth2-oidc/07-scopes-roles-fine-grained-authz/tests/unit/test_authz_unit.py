"""Unit tests for lesson 07: the Rego policy with the real opa binary, the API's layers, failing closed.

Author: Animesh Kumar Dubey
"""

import asyncio
import json
import subprocess
import threading
import time
from pathlib import Path

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from oauth_testkit import FakeIdP, RsaKey
from oauth_authz.api import ORDERS, create_app, from_env
from oauth_authz.opa import OpaClient
from oauth_authz.subject import TokenVerifier, subject_from_claims
from testkit import free_port, need, sh

POLICY = Path(__file__).resolve().parents[2] / "policy"
SCOPES = "openid orders.read orders.refund"
USERS = {  # what Keycloak puts in the tokens of the four realm users (see the integration test)
    "alice": {"preferred_username": "alice", "sub": "u1", "realm_access": {"roles": ["customer"]}, "region": ["eu"]},
    "bob": {"preferred_username": "bob", "sub": "u2", "realm_access": {"roles": ["support"]}, "region": ["eu"]},
    "carol": {"preferred_username": "carol", "sub": "u3", "realm_access": {"roles": ["support"]}, "region": ["us"]},
    "dave": {"preferred_username": "dave", "sub": "u4", "realm_access": {"roles": ["supervisor"]}, "region": ["eu"]},
}


def opa_eval(input_doc: dict) -> dict:
    out = sh([need("opa"), "eval", "-f", "json", "-d", str(POLICY / "orders.rego"), "-I",
              "data.orders.authz.decision"], input=json.dumps(input_doc))
    return json.loads(out.stdout)["result"][0]["expressions"][0]["value"]


# --- the policy, with the real opa binary ---------------------------------------------------------
def test_rego_unit_tests_pass():
    out = sh([need("opa"), "test", str(POLICY), "-v"])
    assert "PASS: 8/8" in out.stdout


def test_rego_is_formatted_and_passes_strict_checks():
    assert sh([need("opa"), "fmt", "-l", str(POLICY)]).stdout.strip() == ""
    sh([need("opa"), "check", "--strict", str(POLICY)])


@pytest.mark.parametrize("user, action, order, allow", [
    ("alice", "read", 1, True), ("alice", "read", 3, False), ("bob", "read", 1, True), ("carol", "read", 1, False),
    ("carol", "read", 3, True), ("dave", "read", 3, True),
    ("alice", "refund", 1, False), ("bob", "refund", 1, True), ("bob", "refund", 2, False), ("bob", "refund", 4, False),
    ("carol", "refund", 3, True), ("dave", "refund", 2, True),
])
def test_decision_matrix_with_opa_eval(user, action, order, allow):
    claims = {**USERS[user], "scope": SCOPES}
    resource = {k: ORDERS[order][k] for k in ("owner", "region", "amount")}
    d = opa_eval({"subject": subject_from_claims(claims).as_input(), "action": action, "resource": resource})
    assert d["allow"] is allow, d["reasons"]


# --- the API's layers, with a scripted policy engine --------------------------------------------------
class Tokens:
    """Stands in for TokenVerifier: the bearer token is a user name, the scope is after a colon."""

    def verify(self, token):
        user, _, scope = token.partition(":")
        if user not in USERS:
            raise jwt.InvalidTokenError("unknown")
        return {**USERS[user], "scope": scope or SCOPES}


def opa_answering(handler):
    return OpaClient("http://opa", http=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def scripted(allow=True, reasons=("scripted",)):
    seen = []

    def handler(request):
        seen.append(json.loads(request.content)["input"])
        return httpx.Response(200, json={"result": {"allow": allow, "reasons": list(reasons)}})

    return opa_answering(handler), seen


def api(opa):
    return TestClient(create_app(Tokens(), opa))


def test_the_policy_gets_subject_action_and_resource():
    opa, seen = scripted()
    r = api(opa).post("/orders/2/refund", headers={"Authorization": "Bearer dave"})
    assert r.json() == {"refunded": 250, "by": "dave", "reasons": ["scripted"]}
    assert seen[0] == {"subject": {"sub": "dave", "roles": ["supervisor"], "region": "eu",
                                   "scopes": ["openid", "orders.read", "orders.refund"]},
                       "action": "refund", "resource": {"owner": "alice", "region": "eu", "amount": 250}}


def test_a_slow_jwks_endpoint_does_not_stop_the_other_requests():
    asked, answer = threading.Event(), threading.Event()

    class SlowKeys(Tokens):
        def verify(self, token):
            asked.set()
            answer.wait(10)
            order.append("token checked")
            return super().verify(token)

    order = []
    app = create_app(SlowKeys(), scripted()[0])

    async def two_requests():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://api") as c:
            slow = asyncio.create_task(c.get("/orders/1", headers={"Authorization": "Bearer dave"}))
            while not asked.is_set():
                await asyncio.sleep(0.01)
            assert (await c.get("/healthz")).status_code == 200
            order.append("healthz")
            answer.set()
            return (await slow).status_code

    assert asyncio.run(two_requests()) == 200
    assert order == ["healthz", "token checked"]


def test_an_error_page_instead_of_the_jwks_is_a_401():
    with FakeIdP() as idp:
        idp.routes["/jwks"] = lambda *_: (200, b"<html>maintenance</html>")
        app = create_app(TokenVerifier(idp.url, "orders-api", idp.url + "/jwks"), scripted()[0])
        token = RsaKey(kid="k1").sign({"sub": "x"})
        r = TestClient(app, raise_server_exceptions=False).get("/orders/1", headers={"Authorization": f"Bearer {token}"})
        assert (r.status_code, r.json()["error"]) == (401, "invalid_token")


def test_a_missing_scope_stops_before_the_policy_is_asked():
    opa, seen = scripted()
    r = api(opa).post("/orders/1/refund", headers={"Authorization": "Bearer dave:openid orders.read"})
    assert r.status_code == 403 and r.json()["error"] == "insufficient_scope" and seen == []


def test_a_policy_deny_is_a_403_with_reasons():
    opa, _ = scripted(False, ["no rule grants this"])
    r = api(opa).get("/orders/3", headers={"Authorization": "Bearer alice"})
    assert r.status_code == 403 and r.json() == {"error": "forbidden", "reasons": ["no rule grants this"],
                                                 "source": "opa"}


@pytest.mark.parametrize("handler, reason", [
    (lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused")), "policy engine unavailable: ConnectError"),
    (lambda r: httpx.Response(200, json={}), "no decision from the policy engine (HTTP 200)"),  # policy not loaded
    (lambda r: httpx.Response(500, text="boom"), "no decision from the policy engine (HTTP 500)"),
    (lambda r: httpx.Response(200, text="not json"), "policy engine unavailable: JSONDecodeError"),
])
def test_the_api_fails_closed(handler, reason):
    r = api(opa_answering(handler)).get("/orders/1", headers={"Authorization": "Bearer alice"})
    assert r.status_code == 503 and r.json()["reasons"] == [reason] and r.json()["source"] == "fail-closed"


def test_token_and_lookup_errors():
    opa, _ = scripted()
    c = api(opa)
    assert c.get("/orders/1").status_code == 401
    assert c.get("/orders/1", headers={"Authorization": "Bearer mallory"}).json()["error"] == "invalid_token"
    assert c.get("/orders/99", headers={"Authorization": "Bearer dave"}).status_code == 404
    assert c.get("/orders/1", headers={"Authorization": "Bearer alice"}).json()["order"]["amount"] == 40
    assert c.get("/healthz").json() == {"status": "ok"}


def test_subject_from_keycloak_claims():
    s = subject_from_claims({"sub": "u9", "scope": "b a", "region": []})
    assert s.sub == "u9" and s.roles == [] and s.region is None and s.scopes == ["a", "b"]
    assert subject_from_claims({"sub": "x", "region": "us"}).region == "us"


def test_token_verifier_checks_signature_issuer_and_audience():
    with FakeIdP() as idp:
        key = RsaKey()
        idp.serve_jwks(key)
        v = TokenVerifier(idp.url, "orders-api", idp.url + "/jwks")
        now = int(time.time())
        good = {"iss": idp.url, "aud": "orders-api", "sub": "s", "iat": now, "exp": now + 60}
        assert v.verify(key.sign(good))["sub"] == "s"
        with pytest.raises(jwt.InvalidAudienceError):
            v.verify(key.sign({**good, "aud": "account"}))


def test_from_env_builds_the_app():
    assert from_env({}).title == "orders API with OPA"


# --- the API with a real OPA server (the opa binary on a free port) ----------------------------------------
def test_api_with_a_real_opa_server():
    port = free_port()
    proc = subprocess.Popen([need("opa"), "run", "--server", f"--addr=127.0.0.1:{port}", str(POLICY / "orders.rego")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                if httpx.get(url + "/health").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.05)
        with api(OpaClient(url)) as c:  # one event loop for the pooled client, as under uvicorn
            assert c.post("/orders/1/refund", headers={"Authorization": "Bearer bob"}).status_code == 200
            r = c.post("/orders/2/refund", headers={"Authorization": "Bearer bob"})
            assert r.status_code == 403 and r.json()["reasons"] == ["no rule grants this"]
            r = c.post("/orders/4/refund", headers={"Authorization": "Bearer bob"})
            # a grant matched, a deny matched too: deny wins, and both are listed
            assert r.json()["reasons"] == ["nobody refunds their own order", "support refunds up to 100 in their region"]
        assert asyncio.run(OpaClient(url).decide({"sub": "x", "roles": [], "region": "eu", "scopes": []}, "read",
                                                 {"owner": "y", "region": "eu", "amount": 1})).allow is False
    finally:
        proc.terminate()
        proc.wait(5)
