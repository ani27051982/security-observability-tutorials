"""Unit: deny-list TTLs, token versions, refresh rotation with reuse detection, the measured trade-offs.

Author: Animesh Kumar Dubey
"""

import threading

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from jwt_revocation import tradeoffs
from jwt_revocation.api import create_app
from jwt_revocation.refresh import Entry, InvalidRefresh, RefreshTokens, ReuseDetected
from jwt_revocation.service import Revoked, TokenService
from jwt_revocation.stores import MemoryDenyList, MemoryVersions, RedisDenyList, RedisVersions


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


class FakeRedis:
    """The four commands the stores use, with real TTL semantics on the test clock."""

    def __init__(self, clock):
        self.clock, self.data, self.expiry = clock, {}, {}

    def _alive(self, key):
        if key in self.expiry and self.expiry[key] <= self.clock():
            self.data.pop(key, None)
            self.expiry.pop(key, None)
        return key in self.data

    def set(self, key, value, ex=None, nx=False):
        if nx and self._alive(key):
            return None
        self.data[key] = str(value).encode()
        if ex:
            self.expiry[key] = self.clock() + ex
        return True

    def exists(self, key):
        return int(self._alive(key))

    def get(self, key):
        return self.data[key] if self._alive(key) else None

    def incr(self, key):
        self.data[key] = str(int(self.get(key) or 0) + 1).encode()
        return int(self.data[key])

    def ttl(self, key):
        return int(self.expiry[key] - self.clock()) if self._alive(key) else -2


def service(clock, deny=None, versions=None, **kw):
    priv = ec.generate_private_key(ec.SECP256R1())
    return TokenService(priv, priv.public_key(), deny or MemoryDenyList(clock), versions or MemoryVersions(),
                        clock=clock, **kw)


# ------------------------------------------------------------------ deny-list
def test_logout_puts_the_jti_on_the_denylist_until_the_token_would_expire():
    clock = Clock()
    deny = MemoryDenyList(clock, leeway=30)
    svc = service(clock, deny)
    token = svc.issue("alice")
    assert svc.verify(token)["sub"] == "alice"
    svc.revoke(token)
    with pytest.raises(Revoked, match="deny-list"):
        svc.verify(token)
    assert deny.size() == 1
    clock.t += 329
    assert deny.size() == 1          # exp (300) + leeway (30) not reached yet
    clock.t += 1
    assert deny.size() == 0          # the entry expired together with the token
    with pytest.raises(jwt.ExpiredSignatureError):
        svc.verify(token)


def test_revoking_an_already_expired_token_stores_nothing():
    clock = Clock()
    deny = MemoryDenyList(clock)
    deny.revoke("old", clock.t - 100)
    assert deny.size() == 0 and deny.peak == 0


def test_a_new_token_after_logout_still_works():
    clock = Clock()
    svc = service(clock)
    svc.revoke(svc.issue("alice"))
    assert svc.verify(svc.issue("alice"))["sub"] == "alice"


# ------------------------------------------------------------------ versions
def test_logout_everywhere_kills_every_token_of_the_user_and_only_theirs():
    clock = Clock()
    svc = service(clock)
    laptop, phone, bob = svc.issue("alice"), svc.issue("alice"), svc.issue("bob")
    assert svc.revoke_all("alice") == 1
    for t in (laptop, phone):
        with pytest.raises(Revoked, match="version"):
            svc.verify(t)
    assert svc.verify(bob)["sub"] == "bob"
    assert svc.verify(svc.issue("alice"))["ver"] == 1


def test_each_check_costs_one_lookup_and_can_be_switched_off():
    clock = Clock()
    full, stateless = service(clock), service(clock, check_denylist=False, check_versions=False)
    for svc, expected in ((full, 2), (stateless, 0)):
        token = svc.issue("alice")
        svc.verify(token)
        assert svc.lookups == expected
    token = stateless.issue("alice")
    stateless.revoke(token)
    assert stateless.verify(token)["sub"] == "alice"   # revoked, but nobody looks


# ------------------------------------------------------------------ Redis-backed stores (fake client)
def test_redis_denylist_sets_ttl_to_remaining_lifetime_plus_leeway():
    clock = Clock()
    fake = FakeRedis(clock)
    deny = RedisDenyList(fake, clock, leeway=30)
    svc = service(clock, deny, RedisVersions(fake))
    token = svc.issue("alice")
    clock.t += 100
    claims = svc.revoke(token)
    assert fake.ttl(f"denylist:{claims['jti']}") == 230
    with pytest.raises(Revoked):
        svc.verify(token)
    deny.revoke("dead", clock.t - 60)
    assert fake.exists("denylist:dead") == 0
    clock.t += 230
    assert not deny.is_revoked(claims["jti"])
    assert svc.revoke_all("alice") == 1 and RedisVersions(fake).current("alice") == 1


# ------------------------------------------------------------------ refresh tokens
def test_refresh_rotation_and_reuse_detection():
    clock = Clock()
    rt = RefreshTokens(clock, ttl=3600)
    first = rt.issue("alice")
    sub, second = rt.rotate(first)
    assert sub == "alice" and second != first
    with pytest.raises(ReuseDetected):
        rt.rotate(first)                  # a stolen copy of the first token comes back
    with pytest.raises(InvalidRefresh):
        rt.rotate(second)                 # the whole family is dead, the real client too
    third = rt.issue("alice")
    clock.t += 3600
    with pytest.raises(InvalidRefresh):
        rt.rotate(third)
    with pytest.raises(InvalidRefresh):
        rt.rotate("never-issued")
    assert rt.revoke_user("alice") == 2


def test_two_parallel_uses_of_one_refresh_token_are_a_reuse():
    class SlowEntry(Entry):
        """The second request arrives between the first one's look at ``used`` and its write."""

        @property
        def used(self):
            seen = self.__dict__["_used"]
            if not started:
                started.append(1)
                second.start()
                second.join(0.2)  # without a lock the thief's request finishes in here
            return seen

        @used.setter
        def used(self, value):
            self.__dict__["_used"] = value

    def use():
        try:
            rt.rotate(token)
            results.append("rotated")
        except ReuseDetected:
            results.append("reuse")

    results, started, second = [], [], threading.Thread(target=use)
    rt = RefreshTokens(Clock())
    token = rt.issue("alice")
    (key, entry), = rt.entries.items()
    rt.entries[key] = SlowEntry(entry.sub, entry.family, entry.exp)
    use()
    second.join()
    assert sorted(results) == ["reuse", "rotated"]


def test_a_purge_running_twice_at_once_does_not_fail():
    class PurgedByAnotherThread(dict):
        def items(self):
            found = list(super().items())
            self.clear()
            return found

    clock = Clock()
    deny = MemoryDenyList(clock)
    deny.entries = PurgedByAnotherThread({"j1": clock.t - 1})
    assert deny.is_revoked("j2") is False


def test_logout_everywhere_on_one_replica_stops_refresh_on_the_other():
    clock = Clock()
    fake = FakeRedis(clock)
    a, b = (TestClient(create_app(service(clock, RedisDenyList(fake, clock), versions),
                                  RefreshTokens(clock, versions=versions)))
            for versions in (RedisVersions(fake), RedisVersions(fake)))
    on_a, on_b = (c.post("/login", json={"sub": "alice"}).json() for c in (a, b))
    b.post("/logout-all", headers={"Authorization": f"Bearer {on_b['access_token']}"})
    # A's refresh families are in A's memory, B could not revoke them: the version in Redis does it
    assert a.post("/refresh", json={"refresh_token": on_a["refresh_token"]}).status_code == 401


# ------------------------------------------------------------------ trade-offs
def test_simulation_shows_the_window_each_strategy_leaves():
    rows = {(r["access_ttl_s"], r["strategy"]): r for ttl in (300, 3600) for r in
            [tradeoffs.simulate(ttl, s, users=30) for s in tradeoffs.STRATEGIES]}
    assert 0 < rows[(300, "none")]["stolen_token_works_s_max"] <= 300
    assert rows[(3600, "none")]["stolen_token_works_s_max"] > 1000
    for ttl in (300, 3600):
        assert rows[(ttl, "denylist")]["stolen_token_works_s_max"] == 0
        assert rows[(ttl, "versions")]["stolen_token_works_s_max"] == 0
        assert rows[(ttl, "none")]["store_lookups_per_request"] == 0
        assert rows[(ttl, "denylist")]["store_lookups_per_request"] == 1
    assert rows[(3600, "denylist")]["denylist_peak_entries"] > rows[(300, "denylist")]["denylist_peak_entries"]


def test_exposure_table_is_linear_in_the_lifetime():
    rows = tradeoffs.exposure_table()
    assert [r["stolen_token_window_without_revocation_s"] for r in rows] == [60, 300, 900, 3600, 86400]
    assert rows[1]["denylist_entries_at_steady_state"] == round(1000 * 330 / 3600)
    assert rows[0]["token_refreshes_per_hour"] == 600_000


# ------------------------------------------------------------------ HTTP
def test_http_login_refresh_logout_and_logout_all():
    clock = Clock()
    client = TestClient(create_app(service(clock), RefreshTokens(clock)))
    assert client.get("/healthz").json()["status"] == "ok"
    login = client.post("/login", json={"sub": "alice"}).json()
    auth = {"Authorization": f"Bearer {login['access_token']}"}
    assert client.get("/me", headers=auth).json()["sub"] == "alice"
    refreshed = client.post("/refresh", json={"refresh_token": login["refresh_token"]}).json()
    assert client.post("/refresh", json={"refresh_token": login["refresh_token"]}).status_code == 401
    assert client.post("/logout", headers=auth).json()["revoked_jti"]
    assert client.get("/me", headers=auth).status_code == 401
    other = {"Authorization": f"Bearer {refreshed['access_token']}"}
    assert client.get("/me", headers=other).status_code == 200
    assert client.post("/logout-all", headers=other).json()["version"] == 1
    assert client.get("/me", headers=other).status_code == 401
    assert client.get("/me").status_code == 401


def test_logout_ends_the_refresh_family_too():
    clock = Clock()
    client = TestClient(create_app(service(clock), RefreshTokens(clock)))
    login = client.post("/login", json={"sub": "alice"}).json()
    out = client.post("/logout", json={"refresh_token": login["refresh_token"]},
                      headers={"Authorization": f"Bearer {login['access_token']}"}).json()
    assert out["refresh_revoked"] is True
    other = {"Authorization": f"Bearer {client.post('/login', json={'sub': 'alice'}).json()['access_token']}"}
    assert client.post("/logout", json={"refresh_token": "never-issued"}, headers=other).json()["refresh_revoked"] is False
    assert client.post("/refresh", json={"refresh_token": login["refresh_token"]}).status_code == 401


def test_logout_with_an_expired_access_token_still_ends_the_refresh_family():
    clock = Clock()
    client = TestClient(create_app(service(clock), RefreshTokens(clock)))
    login = client.post("/login", json={"sub": "alice"}).json()
    body = {"refresh_token": login["refresh_token"]}
    clock.t += 331  # nobody clicks "log out" within five minutes
    r = client.post("/logout", json=body, headers={"Authorization": f"Bearer {login['access_token']}"})
    assert r.status_code == 401
    assert client.post("/refresh", json=body).status_code == 401


def test_a_refresh_during_a_logout_everywhere_gets_no_token():
    clock = Clock()
    svc = service(clock)
    client = TestClient(create_app(svc, RefreshTokens(clock)))
    real_issue, real_revoke_all = svc.issue, svc.revoke_all

    def log_in():
        login = client.post("/login", json={"sub": "alice"}).json()
        return ({"Authorization": f"Bearer {login['access_token']}"}, {"refresh_token": login["refresh_token"]})

    alice, thief = log_in(), log_in()

    def issue_after_the_logout(sub):  # the refresh token was fine, the logout comes before the access token is made
        svc.issue = real_issue
        assert client.post("/logout-all", headers=alice[0]).status_code == 200
        return real_issue(sub)

    svc.issue = issue_after_the_logout
    assert client.post("/refresh", json=thief[1]).status_code == 401

    alice, thief = log_in(), log_in()
    answers = []

    def refresh_after_the_version_moved(sub):  # and the other way round: a whole refresh inside the logout
        version = real_revoke_all(sub)
        answers.append(client.post("/refresh", json=thief[1]).status_code)
        return version

    svc.revoke_all = refresh_after_the_version_moved
    client.post("/logout-all", headers=alice[0])
    assert answers == [401]


def test_env_app(monkeypatch, tmp_path):
    import importlib

    from cryptography.hazmat.primitives import serialization

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (tmp_path / "k.pem").write_bytes(pem)
    monkeypatch.setenv("SIGNING_KEY_FILE", str(tmp_path / "k.pem"))
    monkeypatch.setenv("STORE", "redis")
    import jwt_revocation.api as api

    mod = importlib.reload(api)
    assert isinstance(mod.app.state.service.denylist, RedisDenyList)
    monkeypatch.delenv("STORE")
    monkeypatch.delenv("SIGNING_KEY_FILE")
    assert isinstance(importlib.reload(api).app.state.service.denylist, MemoryDenyList)
