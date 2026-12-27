"""Unit tests for lesson 06: rotation, reuse detection, lifetimes, the grace window, token exchange rules.

Author: Animesh Kumar Dubey
"""

import base64

import pytest
from fastapi.testclient import TestClient

from oauth_refresh_exchange.exchange import ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE, ExchangeError, ExchangePolicy
from oauth_refresh_exchange.rotation import InvalidGrant, RefreshTokenStore, ReuseDetected
from oauth_refresh_exchange.sts import Sts, create_app


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


# --- rotation ---------------------------------------------------------------------------------------
def test_each_refresh_returns_a_new_token_and_retires_the_old():
    s = RefreshTokenStore()
    t1 = s.issue("alice", "spa", "orders.read")
    t2, rec = s.rotate(t1, "spa")
    t3, _ = s.rotate(t2, "spa")
    assert len({t1, t2, t3}) == 3 and rec.sub == "alice"
    assert all(len(h) == 64 for h in s.records) and t1 not in str(s.records)  # only hashes are stored


def test_reusing_a_retired_token_revokes_the_whole_family():
    s = RefreshTokenStore()
    t1 = s.issue("alice", "spa", "orders.read")
    t2, _ = s.rotate(t1, "spa")         # the real client refreshes
    with pytest.raises(ReuseDetected):  # the thief replays the copy of t1
        s.rotate(t1, "spa")
    with pytest.raises(InvalidGrant, match="revoked"):  # and the real client's newest token is dead too
        s.rotate(t2, "spa")
    other = s.issue("alice", "spa", "orders.read")  # another login (another family) is untouched
    assert s.rotate(other, "spa")[0]
    assert s.events == ["issue", "rotate", "reuse", "issue", "rotate"]


def test_the_thief_refreshing_first_also_ends_the_family():
    s = RefreshTokenStore()
    t1 = s.issue("alice", "spa", "orders.read")
    stolen, _ = s.rotate(t1, "spa")    # the thief uses the copy first
    with pytest.raises(ReuseDetected):  # the real client presents t1: reuse
        s.rotate(t1, "spa")
    with pytest.raises(InvalidGrant):   # the thief's successor dies with the family
        s.rotate(stolen, "spa")


def test_unknown_tokens_and_other_clients_are_refused():
    s = RefreshTokenStore()
    t = s.issue("alice", "spa", "orders.read")
    with pytest.raises(InvalidGrant, match="unknown"):
        s.rotate("made-up", "spa")
    with pytest.raises(InvalidGrant, match="another client"):
        s.rotate(t, "evil-app")


def test_idle_and_absolute_lifetimes():
    c = Clock()
    s = RefreshTokenStore(clock=c, idle_s=1800, absolute_s=3600)
    t = s.issue("alice", "spa", "s")
    c.now += 1801
    with pytest.raises(InvalidGrant, match="idle"):
        s.rotate(t, "spa")
    t = s.issue("alice", "spa", "s")
    for _ in range(3):  # refresh every 20 minutes: never idle...
        c.now += 1200
        t, _ = s.rotate(t, "spa")
    c.now += 1200       # ...but the login is now 80 minutes old
    with pytest.raises(InvalidGrant, match="absolute"):
        s.rotate(t, "spa")


def test_the_grace_window_forgives_a_quick_second_use_and_nothing_slower():
    c = Clock()
    s = RefreshTokenStore(clock=c, grace_s=5)
    t1 = s.issue("alice", "spa", "s")
    t2, _ = s.rotate(t1, "spa")
    c.now += 2
    assert s.rotate(t1, "spa")[0] == t2  # two tabs refreshed at once: same successor
    c.now += 10
    with pytest.raises(ReuseDetected):
        s.rotate(t1, "spa")


# --- exchange policy ------------------------------------------------------------------------------
SUBJECT = {"iss": "http://idp", "sub": "alice", "aud": ["orders-api"], "exp": 2_000_000, "scope": "orders.read"}


def test_exchange_narrows_audience_and_scope_and_records_the_actor():
    out = ExchangePolicy().exchange(SUBJECT, "orders-api", "inventory-api", "inventory.read", now=1_999_900)
    assert out["aud"] == "inventory-api" and out["sub"] == "alice" and out["azp"] == "orders-api"
    assert out["act"] == {"sub": "orders-api"} and out["scope"] == "inventory.read"
    assert out["exp"] == 2_000_000  # never outlives the subject token (100 s left, not 300)


def test_exchange_defaults_to_all_scopes_of_the_audience_and_keeps_the_actor_chain():
    subject = {**SUBJECT, "act": {"sub": "gateway"}}
    out = ExchangePolicy().exchange(subject, "orders-api", "inventory-api", None, now=1_000_000)
    assert out["act"] == {"sub": "orders-api", "act": {"sub": "gateway"}} and out["exp"] == 1_000_300


@pytest.mark.parametrize("subject, requester, audience, scope, error", [
    (SUBJECT, "reporting-job", "inventory-api", None, "invalid_request"),        # not sent to the requester
    ({**SUBJECT, "aud": "reporting-job"}, "reporting-job", "inventory-api", None, "invalid_target"),
    (SUBJECT, "orders-api", "payments-api", None, "invalid_target"),
    (SUBJECT, "orders-api", "inventory-api", "inventory.write", "invalid_scope"),
    ({**SUBJECT, "may_act": {"sub": "gateway"}}, "orders-api", "inventory-api", None, "invalid_request"),
])
def test_exchange_refusals(subject, requester, audience, scope, error):
    with pytest.raises(ExchangeError) as e:
        ExchangePolicy().exchange(subject, requester, audience, scope, now=1_000_000)
    assert e.value.error == error


# --- the token endpoint -------------------------------------------------------------------------------
def basic(client, secret):
    return {"Authorization": "Basic " + base64.b64encode(f"{client}:{secret}".encode()).decode()}


def test_endpoint_rotates_and_detects_reuse():
    app = create_app()
    tc = TestClient(app)
    first = app.state.sts.login("alice")
    r1 = tc.post("/token", data={"grant_type": "refresh_token", "client_id": "orders-spa",
                                 "refresh_token": first["refresh_token"]})
    assert r1.status_code == 200 and r1.json()["refresh_token"] != first["refresh_token"]
    replay = tc.post("/token", data={"grant_type": "refresh_token", "client_id": "orders-spa",
                                     "refresh_token": first["refresh_token"]})
    assert replay.json()["error"] == "invalid_grant" and "reused" in replay.json()["error_description"]
    assert tc.get("/healthz").json() == {"status": "ok"} and tc.get("/jwks").json()["keys"][0]["kid"] == "sts-1"


def test_endpoint_exchanges_a_verified_subject_token():
    app = create_app()
    sts = app.state.sts
    tc = TestClient(app)
    subject = sts.login("alice")["access_token"]
    form = {"grant_type": TOKEN_EXCHANGE, "subject_token": subject, "subject_token_type": ACCESS_TOKEN_TYPE,
            "audience": "inventory-api", "scope": "inventory.read"}
    r = tc.post("/token", data=form, headers=basic("orders-api", "orders-secret"))
    assert r.status_code == 200 and r.json()["issued_token_type"] == ACCESS_TOKEN_TYPE
    claims = sts.verify(r.json()["access_token"])
    assert claims["aud"] == "inventory-api" and claims["act"] == {"sub": "orders-api"}
    # every way to get it wrong
    assert tc.post("/token", data=form).status_code == 401
    assert tc.post("/token", data=form, headers=basic("orders-api", "wrong")).status_code == 401
    assert tc.post("/token", data=form, headers={"Authorization": "Bearer x"}).status_code == 401
    assert tc.post("/token", data={**form, "subject_token_type": "urn:x"},
                   headers=basic("orders-api", "orders-secret")).json()["error"] == "invalid_request"
    forged = Sts().login("alice")["access_token"]  # signed by another STS
    assert tc.post("/token", data={**form, "subject_token": forged},
                   headers=basic("orders-api", "orders-secret")).json()["error"] == "invalid_request"
    assert tc.post("/token", data=form, headers=basic("reporting-job", "job-secret")).json()["error"] == "invalid_request"
    assert tc.post("/token", data={"grant_type": "password"}).json()["error"] == "unsupported_grant_type"


@pytest.mark.parametrize("authorization", [
    basic("nobody", "\0")["Authorization"],                    # an unknown client, whatever secret it sends
    basic("nobody", "")["Authorization"],
    basic("orders-api", "s\u00e9cret")["Authorization"],       # not ASCII
    "Basic ###", "Basic", "Basic /////w==",                    # not base64, empty, not UTF-8
])
def test_client_authentication_refuses_everyone_else(authorization):
    tc = TestClient(create_app(), raise_server_exceptions=False)
    r = tc.post("/token", data={"grant_type": TOKEN_EXCHANGE}, headers={"Authorization": authorization})
    assert (r.status_code, r.json()["error"]) == (401, "invalid_client")
