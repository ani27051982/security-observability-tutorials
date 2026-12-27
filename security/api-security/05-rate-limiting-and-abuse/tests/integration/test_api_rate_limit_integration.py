"""Integration: two replicas sharing one Redis bucket against two replicas with their own memory.

Author: Animesh Kumar Dubey

* ``redis:8.12.2-alpine`` runs the token bucket as one Lua script (atomic per key). Alice's
  20 requests, alternating between replica A and B, get about 10 answers (the per-user burst);
* with in-memory buckets each replica has its own 10: all 20 pass. Behind a load balancer with N
  replicas, a per-process limit is N times the limit you wrote down;
* the Java app answers 429 with ``Retry-After`` over real HTTP.
"""

import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from testkit import docker_run, serve_python

from apisec_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]
PY = lesson_python(__file__)
ALICE = {"Authorization": "Bearer lab-token-alice"}


@pytest.fixture(scope="module")
def redis_url():
    import redis

    with docker_run("redis:8.12.2-alpine", port=6379, name=f"secobs-apisec-redis-{int(time.time())}") as c:
        url = f"redis://127.0.0.1:{c['port']}/0"
        deadline = time.monotonic() + 60
        while True:
            try:
                redis.Redis.from_url(url).ping()
                break
            except redis.exceptions.ConnectionError:
                assert time.monotonic() < deadline
                time.sleep(0.5)
        yield url


def status(url, headers=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=10) as r:
            return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)


def alternate(a, b, n=20):
    return sum(status(f"{(a, b)[i % 2]}/fixed/orders", ALICE)[0] == 200 for i in range(n))


def test_shared_redis_bucket_holds_across_replicas(redis_url):
    import redis

    env = {"LIMITER": "redis", "REDIS_URL": redis_url}
    with serve_python("api_rate_limit.api:app", cwd=PY, env=env) as a, serve_python("api_rate_limit.api:app", cwd=PY, env=env) as b:
        allowed = alternate(a, b)
        assert 10 <= allowed <= 12  # the burst, plus at most a refill or two while the loop runs
        code, headers = status(f"{a}/fixed/orders", ALICE)
        assert code == 429 and int({k.lower(): v for k, v in headers.items()}["retry-after"]) >= 1
        assert 0 < redis.Redis.from_url(redis_url).ttl("rl:user:alice") <= 3  # idle buckets expire


def test_a_replica_with_a_wrong_clock_shares_the_same_bucket(redis_url, monkeypatch):
    """Refill time comes from Redis: with the replicas' clocks, 60 s of skew refilled the bucket on every switch."""
    import importlib

    import redis

    from api_rate_limit import bucket

    client, real = redis.Redis.from_url(redis_url), time.time
    replicas = []
    for skew in (0, 60):
        monkeypatch.setattr(time, "time", lambda skew=skew: real() + skew)
        replicas.append(importlib.reload(bucket).RedisTokenBucket(client, 10, 5.0, prefix="skew:"))
    allowed = sum(replicas[i % 2].take("user:alice").allowed for i in range(40))
    assert 10 <= allowed <= 12


def test_per_process_buckets_multiply_the_limit():
    with serve_python("api_rate_limit.api:app", cwd=PY) as a, serve_python("api_rate_limit.api:app", cwd=PY) as b:
        assert alternate(a, b) == 20


def test_java_429_and_retry_after():
    with serve_java(LESSON) as base:
        answers = [status(f"{base}/fixed/orders", ALICE) for _ in range(15)]
        refused = [{k.lower(): v for k, v in h.items()} for code, h in answers if code == 429]
        assert len(refused) >= 3
        assert refused[0]["retry-after"] == "1" and refused[0]["ratelimit-policy"] == "10;w=2"
