"""Unit: bucket arithmetic, 429 + Retry-After, X-Forwarded-For spoofing, stuffing and spraying.

Author: Animesh Kumar Dubey
"""

import pytest
from fastapi.testclient import TestClient

from api_rate_limit.api import create_app
from api_rate_limit.bucket import TokenBucket
from api_rate_limit.client_ip import leftmost_xff, trusted_client_ip


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture()
def lab():
    clock = Clock()
    app = create_app(lambda cap, rate: TokenBucket(cap, rate, clock))
    client = TestClient(app, client=("127.0.0.1", 50000))  # as if behind one proxy on 127.0.0.1
    return clock, app, client


# ------------------------------------------------------------------ the bucket
def test_burst_then_sustained_rate_and_exact_retry_after():
    clock = Clock()
    bucket = TokenBucket(capacity=5, rate=1 / 12, clock=clock)
    assert [bucket.take("k").allowed for _ in range(6)] == [True] * 5 + [False]
    denied = bucket.take("k")
    assert (denied.allowed, denied.retry_after, denied.remaining) == (False, 12, 0)
    clock.t += 11
    assert bucket.take("k").retry_after == 1
    clock.t += 1
    assert bucket.take("k").allowed
    clock.t += 3600
    assert bucket.take("k").remaining == 4  # refill stops at capacity


def test_keys_are_independent_and_costs_count():
    bucket = TokenBucket(capacity=10, rate=1, clock=Clock())
    assert bucket.take("a", cost=10).allowed and not bucket.take("a").allowed
    assert bucket.take("b").remaining == 9
    with pytest.raises(ValueError):
        TokenBucket(0, 1)


# ------------------------------------------------------------------ client IP
def test_leftmost_xff_is_whatever_the_client_wrote():
    assert leftmost_xff("10.0.0.1", "6.6.6.6, 203.0.113.9") == "6.6.6.6"
    assert leftmost_xff("10.0.0.1", None) == "10.0.0.1"


@pytest.mark.parametrize("peer,xff,hops,expected", [
    ("10.0.0.1", "6.6.6.6, 203.0.113.9", 1, "203.0.113.9"),     # one proxy: the entry it appended
    ("10.0.0.1", "6.6.6.6, 203.0.113.9, 10.0.0.2", 2, "203.0.113.9"),  # two proxies (CDN + LB)
    ("198.51.100.7", "6.6.6.6", 1, "198.51.100.7"),             # not via a trusted proxy: the peer
    ("10.0.0.1", None, 1, "10.0.0.1"),
    ("10.0.0.1", "garbage", 1, "garbage"),
    ("not-an-ip", "6.6.6.6", 1, "not-an-ip"),
])
def test_trusted_client_ip(peer, xff, hops, expected):
    assert trusted_client_ip(peer, xff, ("10.0.0.0/8",), hops) == expected


def test_a_chain_of_only_proxies_falls_back_to_the_peer():
    assert trusted_client_ip("10.0.0.1", "10.0.0.3", ("10.0.0.0/8",), hops=3) == "10.0.0.1"


# ------------------------------------------------------------------ HTTP
def attempt(client, path, user="alice", password="guess", xff=None):
    headers = {"X-Forwarded-For": xff} if xff else {}
    return client.post(path, json={"username": user, "password": password}, headers=headers)


def test_rotating_xff_defeats_the_vulnerable_limit(lab):
    _, app, client = lab
    codes = [attempt(client, "/vulnerable/login", xff=f"198.51.100.{i}").status_code for i in range(200)]
    assert codes.count(429) == 0 and app.state.stats["vulnerable_login_attempts"] == 200
    fixed = [attempt(client, "/fixed/login", xff=f"198.51.100.{i}").status_code for i in range(200)]
    assert fixed.count(401) == 5 and fixed.count(429) == 195


def test_spraying_many_accounts_from_one_ip_hits_the_ip_bucket(lab):
    _, app, client = lab
    codes = [attempt(client, "/fixed/login", user=f"user{i}").status_code for i in range(50)]
    assert codes.count(401) == 5 and codes.count(429) == 45


def test_429_carries_retry_after_and_ratelimit_headers(lab):
    clock, _, client = lab
    for _ in range(5):
        attempt(client, "/fixed/login")
    resp = attempt(client, "/fixed/login")
    assert resp.status_code == 429
    assert resp.headers["retry-after"] == "12"
    assert resp.headers["ratelimit-policy"] == "5;w=60"
    assert resp.headers["ratelimit"] == "limit=5, remaining=0, reset=12"
    clock.t += 12  # the IP bucket has a token again, alice's account bucket does not
    locked = attempt(client, "/fixed/login", user="alice", password="dev-only-not-a-secret")
    assert (locked.status_code, locked.headers["retry-after"], locked.headers["ratelimit-policy"]) == (429, "168", "5;w=900")
    clock.t += 12  # that refused try still spent the IP's token (it was an attempt from this IP)
    assert attempt(client, "/fixed/login", user="bob", password="dev-only-not-a-secret-either").json() == {
        "token": "lab-token-bob"}


def test_vulnerable_login_limit_trips_without_xff(lab):
    _, _, client = lab
    codes = [attempt(client, "/vulnerable/login").status_code for _ in range(6)]
    assert codes[-1] == 429
    assert attempt(client, "/vulnerable/login", xff="6.6.6.6", password="dev-only-not-a-secret").status_code == 200


def test_per_user_api_limit_isolates_users(lab):
    clock, _, client = lab
    alice, bob = {"Authorization": "Bearer lab-token-alice"}, {"Authorization": "Bearer lab-token-bob"}
    codes = [client.get("/fixed/orders", headers=alice).status_code for _ in range(15)]
    assert codes.count(200) == 10 and codes.count(429) == 5
    assert client.get("/fixed/orders", headers=bob).headers["ratelimit"] == "limit=10, remaining=9, reset=0"
    assert client.get("/fixed/orders", headers=alice).headers["retry-after"] == "1"
    clock.t += 1
    assert [client.get("/fixed/orders", headers=alice).status_code for _ in range(6)].count(200) == 5
    assert all(client.get("/vulnerable/orders", headers=alice).status_code == 200 for _ in range(50))
    assert client.get("/fixed/orders").status_code == 401
    assert client.get("/healthz").json() == {"status": "ok"}


def test_env_app(monkeypatch):
    import importlib

    import api_rate_limit.api as api

    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8")
    assert importlib.reload(api).app.title.startswith("Rate limiting")
