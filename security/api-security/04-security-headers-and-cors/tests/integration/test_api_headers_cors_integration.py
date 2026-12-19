"""Integration: CORS and security headers over real HTTP from the Python and Java apps.

Author: Animesh Kumar Dubey

The test plays the browser: it sends the Origin header and applies the browser's CORS check to
the answer. Spring refuses a CORS request from an unknown origin with 403; FastAPI answers 200
without CORS headers. Both mean the same to a browser: the page cannot read the response.
"""

import urllib.error
import urllib.request
from pathlib import Path

import pytest
from testkit import serve_python

from apisec_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]
GOOD, EVIL = "https://app.example.com", "https://evil-example.com"


@pytest.fixture(scope="module", params=["python", "java"])
def app(request):
    if request.param == "python":
        with serve_python("api_headers_cors.api:app", cwd=lesson_python(__file__)) as base:
            yield base
    else:
        with serve_java(LESSON) as base:
            yield base


def get(url, origin):
    req = urllib.request.Request(url, headers={"Origin": origin, "Cookie": "session=lab-session-alice"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers


def readable(headers, origin):
    return headers.get("Access-Control-Allow-Origin") == origin and headers.get("Access-Control-Allow-Credentials") == "true"


def test_attacker_origin(app):
    status, headers = get(f"{app}/vulnerable/account", EVIL)
    assert status == 200 and readable(headers, EVIL)
    _, headers = get(f"{app}/fixed/account", EVIL)
    assert not readable(headers, EVIL)


def test_frontend_and_headers(app):
    status, headers = get(f"{app}/fixed/account", GOOD)
    assert status == 200 and readable(headers, GOOD)
    assert any("Origin" in v for v in headers.get_all("Vary") or [])
    for name in ("Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy",
                 "Cross-Origin-Resource-Policy"):
        assert headers.get(name), name
    assert "no-store" in headers["Cache-Control"]
