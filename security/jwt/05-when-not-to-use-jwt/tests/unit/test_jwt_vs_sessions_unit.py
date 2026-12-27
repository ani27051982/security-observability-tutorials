"""Unit: sessions revoke now, JWTs live until exp; sizes and the decision table.

Author: Animesh Kumar Dubey
"""

import jwt
import pytest
from fastapi.testclient import TestClient

from jwt_vs_sessions import measure
from jwt_vs_sessions.api import create_app
from jwt_vs_sessions.decision import RULES, Situation, recommend
from jwt_vs_sessions.sessions import SessionStore
from jwt_vs_sessions.tokens import JwtAuth


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


def test_session_id_is_256_bits_and_revocation_is_immediate():
    clock = Clock()
    store = SessionStore(clock)
    sid = store.create("alice")
    assert len(sid) == 43
    assert store.get(sid).sub == "alice"
    assert store.revoke(sid) and store.get(sid) is None
    assert not store.revoke(sid)


def test_session_idle_and_absolute_timeouts():
    clock = Clock()
    store = SessionStore(clock, idle_timeout=1800, absolute_timeout=3600)
    sid = store.create("alice")
    clock.t += 1799
    assert store.get(sid) is not None       # activity extends the idle timer
    clock.t += 1799
    assert store.get(sid) is not None
    clock.t += 1                            # 3599 s old, active, still inside the absolute timeout
    assert store.get(sid) is not None
    clock.t += 2                            # absolute timeout passed
    assert store.get(sid) is None
    idle = store.create("bob")
    clock.t += 1801
    assert store.get(idle) is None


def test_ban_deletes_every_session_of_the_user():
    store = SessionStore(Clock())
    a, b, c = store.create("alice"), store.create("alice"), store.create("bob")
    assert store.revoke_user("alice") == 2
    assert store.get(a) is None and store.get(b) is None and store.get(c).sub == "bob"
    assert store.lookups == 3


def test_a_logout_during_a_request_or_a_ban_is_not_an_error():
    store = SessionStore(Clock())
    sid = store.create("alice")
    now = store.clock()

    def clock_with_a_logout_in_between():
        store.revoke(sid)
        return now + 1801

    store.clock = clock_with_a_logout_in_between
    assert store.get(sid) is None  # expired, and already deleted by another request

    class LogsOutMeanwhile(dict):
        def items(self):
            found = list(super().items())
            self.pop(phone)
            return found

    phone, laptop = store.create("bob"), store.create("bob")
    store.sessions = LogsOutMeanwhile(store.sessions)
    assert store.revoke_user("bob") == 1 and not store.sessions  # the one that logged out is not counted twice


def test_a_jwt_survives_logout_until_exp():
    clock = Clock()
    auth = JwtAuth(clock, ttl=900)
    token = auth.issue("alice")
    clock.t += 899
    assert auth.verify(token)["sub"] == "alice"   # whatever the user clicked, the copy works
    clock.t += 1
    with pytest.raises(jwt.ExpiredSignatureError):
        auth.verify(token)


def test_size_report_crosses_the_cookie_and_header_limits():
    rows = {r["claims"].split(" ")[0]: r for r in measure.size_report()}
    assert rows["minimal"]["session_cookie_header_bytes"] == 55
    assert rows["minimal"]["jwt_es256_header_bytes"] > 5 * 55
    assert rows["typical"]["es256_fits_one_cookie"]
    assert rows["fat"]["es256_fits_one_cookie"] and rows["fat"]["es256_fits_8k_header"]
    assert not rows["giant"]["es256_fits_one_cookie"]
    assert not rows["giant"]["es256_fits_8k_header"]
    assert rows["giant"]["jwt_rs256_header_bytes"] - rows["giant"]["jwt_es256_header_bytes"] == 256


def test_permissions_are_distinct_and_realistic():
    p = measure.permissions(300)
    assert len(set(p)) == 300 and p[0] == "orders:read:region-00"


def test_revocation_report_and_benchmark():
    rows = measure.revocation_report(900)
    assert [r["works_after_revoke_s"] for r in rows] == [0, 900, 0]
    bench = measure.benchmark(iterations=20)
    assert bench["es256_verify_us"] > bench["session_lookup_us"] > 0


@pytest.mark.parametrize("flags,expected", [
    ({}, "server session"),
    ({"browser_first_party": True}, "server session in an HttpOnly"),
    ({"browser_first_party": True, "many_independent_verifiers": True}, "server session in an HttpOnly"),
    ({"instant_revocation": True}, "server session, or JWT + a deny-list"),
    ({"many_independent_verifiers": True}, "short-lived JWT"),
    ({"many_independent_verifiers": True, "large_authorization_data": True}, "opaque reference token"),
    ({"federated_identity": True, "browser_first_party": True}, "JWT (an OIDC ID token"),
    ({"claims_change_often": True}, "session, or short JWT"),
    ({"service_to_service": True}, "short-lived JWT (client credentials)"),
])
def test_decision_table(flags, expected):
    choice, reason = recommend(Situation(**flags))
    assert choice.startswith(expected) and reason


def test_every_rule_is_reachable():
    for flag, choice, _ in RULES:
        assert recommend(Situation(**{flag: True}))[0] == choice


def test_http_logout_and_ban():
    client = TestClient(create_app(), base_url="https://testserver")
    assert client.get("/healthz").json() == {"status": "ok"}
    resp = client.post("/session/login", json={"sub": "alice", "permissions": 5})
    cookie = resp.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=lax" in cookie
    assert client.get("/session/me").json() == {"sub": "alice", "permissions": 5}
    token = client.post("/jwt/login", json={"sub": "alice", "permissions": 5}).json()["access_token"]
    bearer = {"Authorization": f"Bearer {token}"}
    assert client.post("/jwt/logout").json()["revoked"] is False
    assert client.get("/jwt/me", headers=bearer).status_code == 200
    assert client.post("/admin/ban/alice").json() == {"sessions_revoked": 1, "jwts_revoked": 0}
    assert client.get("/session/me").status_code == 401
    assert client.get("/jwt/me", headers=bearer).json()["banned_but_valid"] is True
    client.post("/session/login", json={"sub": "bob"})
    assert client.post("/session/logout").json()["revoked"] is True
    assert client.get("/jwt/me", headers={"Authorization": "Bearer nope"}).status_code == 401
