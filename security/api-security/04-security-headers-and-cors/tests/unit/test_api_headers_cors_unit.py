"""Unit: which origins can read the account with the victim's cookie, and which headers are sent.

Author: Animesh Kumar Dubey
"""

import pytest
from fastapi.testclient import TestClient

from api_headers_cors import cors
from api_headers_cors.api import create_app
from api_headers_cors.headers import API_SECURITY_HEADERS

GOOD = "https://app.example.com"
ATTACKERS = ["https://evil-example.com", "null", "https://notexample.com"]
COOKIE = {"session": "lab-session-alice"}


@pytest.fixture()
def client():
    c = TestClient(create_app())
    c.cookies.update(COOKIE)
    return c


def browser_would_let_page_read(resp, origin):
    """The browser's check for a credentialed request (Fetch standard, CORS check)."""
    return resp.headers.get("access-control-allow-origin") == origin and \
        resp.headers.get("access-control-allow-credentials") == "true"


@pytest.mark.parametrize("origin", ATTACKERS)
def test_attacker_origins_read_the_account_on_vulnerable_only(client, origin):
    v = client.get("/vulnerable/account", headers={"Origin": origin})
    f = client.get("/fixed/account", headers={"Origin": origin})
    assert v.json()["iban_last4"] == "4242" and f.status_code == 200  # the server answers both...
    assert browser_would_let_page_read(v, origin)                    # ...the browser hands one to the attacker
    assert not browser_would_let_page_read(f, origin)


def test_the_real_frontend_still_works(client):
    resp = client.get("/fixed/account", headers={"Origin": GOOD})
    assert browser_would_let_page_read(resp, GOOD)
    assert resp.headers["access-control-expose-headers"] == "RateLimit"


def test_suffix_check_is_the_bug():
    assert cors.suffix_trusted("https://evil-example.com")
    assert not cors.suffix_trusted("https://example.com.evil.test")  # this spelling fails, the other passes
    assert cors.suffix_trusted("null")


def test_vary_origin_on_every_fixed_response_and_none_on_vulnerable(client):
    for origin in (GOOD, "https://evil-example.com", None):
        headers = {"Origin": origin} if origin else {}
        assert client.get("/fixed/account", headers=headers).headers["vary"] == "Origin"
    assert "vary" not in client.get("/vulnerable/account", headers={"Origin": GOOD}).headers


def test_preflight_is_limited_to_what_the_api_uses(client):
    def preflight(path, method, headers):
        return client.options(path, headers={"Origin": GOOD, "Access-Control-Request-Method": method,
                                             "Access-Control-Request-Headers": headers})

    ok = preflight("/fixed/account", "PATCH", "Content-Type, Authorization")
    assert ok.status_code == 204 and ok.headers["access-control-allow-origin"] == GOOD
    assert ok.headers["access-control-max-age"] == "600"
    for method, hdrs in (("DELETE", ""), ("GET", "X-Debug")):
        assert "access-control-allow-origin" not in preflight("/fixed/account", method, hdrs).headers
    evil = client.options("/vulnerable/account", headers={"Origin": "null", "Access-Control-Request-Method": "DELETE",
                                                           "Access-Control-Request-Headers": "X-Debug"})
    assert evil.headers["access-control-allow-methods"] == "DELETE"
    assert evil.headers["access-control-allow-headers"] == "X-Debug"


def test_security_headers_on_fixed_only(client):
    fixed = client.get("/fixed/account").headers
    vulnerable = client.get("/vulnerable/account").headers
    for name, value in API_SECURITY_HEADERS.items():
        assert fixed[name] == value
        assert name.lower() not in vulnerable


def test_a_crash_answers_with_the_same_headers():
    app = create_app()

    @app.get("/fixed/crash")
    def crash():
        raise RuntimeError("db-password in this message")

    resp = TestClient(app, raise_server_exceptions=False).get("/fixed/crash", headers={"Origin": GOOD})
    assert resp.status_code == 500 and resp.json() == {"detail": "internal error"}
    for name, value in API_SECURITY_HEADERS.items():
        assert resp.headers.get(name) == value, name
    assert resp.headers["access-control-allow-origin"] == GOOD   # the frontend can read the status of the failure


def test_no_origin_no_cors_and_no_session_401(client):
    assert cors.vulnerable(cors.Request("GET", None)) == {}
    assert client.get("/healthz").json() == {"status": "ok"}
    client.cookies.clear()
    assert client.get("/fixed/account").status_code == 401


def test_strict_without_credentials():
    out = cors.strict(cors.Request("GET", GOOD), cors.StrictPolicy(credentials=False))
    assert "Access-Control-Allow-Credentials" not in out
