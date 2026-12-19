"""Integration: two replicas behind one Redis, against two replicas with per-process memory.

Author: Animesh Kumar Dubey

* Redis (``redis:8.12.2-alpine``) holds the deny-list and versions: a logout on replica A is
  refused on replica B at once, and the deny-list key carries a TTL equal to the token's
  remaining life plus the leeway;
* with ``STORE=memory`` the same logout is invisible to replica B: the stolen token still works
  there, which is the bug a per-instance deny-list ships;
* the Java app runs the same flow over HTTP.
"""

import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from testkit import docker_run, http, serve_python

from jwt_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]
PY = lesson_python(__file__)
REDIS_IMAGE = "redis:8.12.2-alpine"


@pytest.fixture(scope="module")
def key_file(tmp_path_factory):
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path_factory.mktemp("keys") / "signing.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return str(path)


@pytest.fixture(scope="module")
def redis_url():
    import redis

    with docker_run(REDIS_IMAGE, port=6379, name=f"secobs-jwt-redis-{int(time.time())}") as c:
        url = f"redis://127.0.0.1:{c['port']}/0"
        deadline = time.monotonic() + 60
        while True:
            try:
                redis.Redis.from_url(url).ping()
                break
            except redis.exceptions.ConnectionError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)
        yield url


def replicas(env):
    return serve_python("jwt_revocation.api:app", cwd=PY, env={**env, "INSTANCE": "a"}), \
        serve_python("jwt_revocation.api:app", cwd=PY, env={**env, "INSTANCE": "b"})


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def test_shared_redis_revokes_on_every_replica(key_file, redis_url):
    import redis

    a_ctx, b_ctx = replicas({"STORE": "redis", "REDIS_URL": redis_url, "SIGNING_KEY_FILE": key_file})
    with a_ctx as a, b_ctx as b:
        _, login = http("POST", f"{a}/login", {"sub": "alice"})
        token = login["access_token"]
        assert http("GET", f"{b}/me", headers=bearer(token))[1]["instance"] == "b"
        _, out = http("POST", f"{a}/logout", headers=bearer(token))
        assert http("GET", f"{b}/me", headers=bearer(token))[0] == 401
        ttl = redis.Redis.from_url(redis_url).ttl(f"denylist:{out['revoked_jti']}")
        assert 300 < ttl <= 330  # remaining life (about 300 s) + 30 s leeway, then Redis forgets it
        _, second = http("POST", f"{b}/login", {"sub": "alice"})
        http("POST", f"{b}/logout-all", headers=bearer(second["access_token"]))
        assert http("GET", f"{a}/me", headers=bearer(second["access_token"]))[0] == 401
        _, third = http("POST", f"{a}/login", {"sub": "alice"})
        assert http("GET", f"{b}/me", headers=bearer(third["access_token"]))[1]["ver"] == 1


def test_per_process_memory_misses_a_logout_on_the_other_replica(key_file):
    a_ctx, b_ctx = replicas({"STORE": "memory", "SIGNING_KEY_FILE": key_file})
    with a_ctx as a, b_ctx as b:
        _, login = http("POST", f"{a}/login", {"sub": "alice"})
        token = login["access_token"]
        http("POST", f"{a}/logout", headers=bearer(token))
        assert http("GET", f"{a}/me", headers=bearer(token))[0] == 401
        code, body = http("GET", f"{b}/me", headers=bearer(token))
        assert (code, body["sub"]) == (200, "alice")  # the bug: B never heard of the logout


def test_java_app_flow():
    with serve_java(LESSON) as base:
        _, login = http("POST", f"{base}/login", {"sub": "alice"})
        token = login["access_token"]
        assert http("GET", f"{base}/me", headers=bearer(token))[0] == 200
        assert http("POST", f"{base}/refresh", {"refresh_token": login["refresh_token"]})[0] == 200
        assert http("POST", f"{base}/refresh", {"refresh_token": login["refresh_token"]})[0] == 401
        http("POST", f"{base}/logout", headers=bearer(token))
        assert http("GET", f"{base}/me", headers=bearer(token))[0] == 401
