"""Integration: the real servers enforce header limits that JWT size runs into; ban and logout over HTTP.

Author: Animesh Kumar Dubey

* Tomcat (Spring Boot) refuses a request whose headers exceed 8 KB: a JWT carrying 300
  permissions (about 11 KB) gets ``400`` before any application code runs. Uvicorn (h11) accepts
  the same token, and even a 26 KB one, so the same credential works on one service and fails on
  the next (or at an nginx in front, 8 KB per header line by default). The limit is your servers'
  and proxies', not the JWT's.
* a ban deletes the session at once; the JWT issued before the ban still opens ``/jwt/me``.
"""

import urllib.error
import urllib.request
from pathlib import Path

import pytest
from testkit import http, serve_python

from jwt_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def python_app():
    with serve_python("jwt_vs_sessions.api:app", cwd=lesson_python(__file__)) as base:
        yield base


@pytest.fixture(scope="module")
def java_app():
    with serve_java(LESSON) as base:
        yield base


def status_with_bearer(base, token):
    req = urllib.request.Request(f"{base}/jwt/me", headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def token(base, n):
    return http("POST", f"{base}/jwt/login", {"sub": "alice", "permissions": n})[1]["access_token"]


def test_header_limits_differ_per_server(python_app, java_app):
    assert status_with_bearer(java_app, token(java_app, 60)) == 200     # about 2.6 KB
    assert status_with_bearer(java_app, token(java_app, 300)) == 400    # about 11 KB > Tomcat's 8 KB
    assert status_with_bearer(python_app, token(python_app, 300)) == 200
    assert status_with_bearer(python_app, token(python_app, 700)) == 200  # about 26 KB: h11 does not mind


@pytest.mark.parametrize("which", ["python", "java"])
def test_ban_kills_the_session_not_the_jwt(which, python_app, java_app):
    base = python_app if which == "python" else java_app
    req = urllib.request.Request(f"{base}/session/login", data=b'{"sub": "carol"}', method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        set_cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in set_cookie or "httponly" in set_cookie
    cookie = {"Cookie": set_cookie.split(";")[0]}
    assert http("GET", f"{base}/session/me", headers=cookie)[0] == 200
    jwt_token = http("POST", f"{base}/jwt/login", {"sub": "carol"})[1]["access_token"]
    assert http("POST", f"{base}/admin/ban/carol")[1]["sessions_revoked"] == 1
    assert http("GET", f"{base}/session/me", headers=cookie)[0] == 401
    code, body = http("GET", f"{base}/jwt/me", headers={"Authorization": f"Bearer {jwt_token}"})
    assert (code, body["banned_but_valid"]) == (200, True)
