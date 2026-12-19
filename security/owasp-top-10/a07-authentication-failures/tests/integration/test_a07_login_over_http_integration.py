"""A07 over real HTTP: both login services under uvicorn with production hashing cost.

Author: Animesh Kumar Dubey

The timing oracle is measured the way an attacker measures it, from a client over a socket, with
the default scrypt cost (n=2^14, r=8, p=5, about 150 ms). Session fixation is replayed with raw
Cookie headers, as a browser that was handed a planted id would send them.
"""

import json
import statistics
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]
APPS = {"vulnerable": ("owasp_a07_vuln.app:app", "sid", "correct-horse-battery-staple"),
        "fixed": ("owasp_a07_fixed.app:app", "__Host-sid", "correct-horse-battery-staple-9")}


def call(method, url, body=None, cookie=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None, method=method,
                                 headers={"Content-Type": "application/json", **({"Cookie": cookie} if cookie else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get_all("Set-Cookie") or []


def timed(url, user):
    samples = []
    for _ in range(5):
        start = time.perf_counter()
        call("POST", url + "/login", {"username": user, "password": "not-the-password"})
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples)


@pytest.fixture(scope="module", params=["vulnerable", "fixed"])
def server(request):
    app, cookie, password = APPS[request.param]
    with serve_python(app, cwd=LESSON / request.param / "python", timeout=90) as base:
        yield request.param, base, cookie, password


def test_username_timing_oracle_over_http(server):
    side, base, _, _ = server
    known, unknown = timed(base, "bob"), timed(base, "nobody-here")
    if side == "vulnerable":
        assert known > 80 and unknown < known / 5  # ~150 ms against ~1 ms: bob exists
    else:
        assert 0.6 < known / unknown < 1.6  # both pay one full scrypt


def test_session_fixation_over_http(server):
    side, base, name, password = server
    if side == "vulnerable":
        _, cookies = call("GET", base + "/login")
        planted = cookies[0].split(";")[0]  # sid=...
    else:
        planted = f"{name}=planted-by-attacker"
    status, _ = call("POST", base + "/login", {"username": "alice", "password": password}, cookie=planted)
    assert status == 200
    me, _ = call("GET", base + "/me", cookie=planted)  # the attacker replays the id it planted
    assert me == (200 if side == "vulnerable" else 401)
