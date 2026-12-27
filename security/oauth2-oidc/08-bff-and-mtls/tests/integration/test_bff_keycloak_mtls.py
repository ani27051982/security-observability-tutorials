"""Integration: alice signs in to the BFF through Keycloak; the BFF calls the orders service over mTLS.

Author: Animesh Kumar Dubey

The orders service (mTLS, in the test process) checks the BFF's certificate and verifies alice's
Keycloak token against the realm's JWKS. The browser only ever holds the BFF's session cookie.
"""

import asyncio
import time
from pathlib import Path

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from oauth_testkit import browser_login, client_secret, new_browser, query_of, serve_java
from oauth_bff_mtls.bff import BffConfig, create_app
from oauth_bff_mtls.certs import Ca
from oauth_bff_mtls.mtls import MtlsOrdersServer, server_context
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]
REDIRECT = "http://127.0.0.1/bff/callback"


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca = Ca()
    ca.write(d)
    ca.issue("orders", server=True).write(d, "server")
    ca.issue("bff").write(d, "bff")
    ca.issue("batch").write(d, "batch")
    return d


@pytest.fixture(scope="module")
def orders(keycloak, pki):
    jwks = jwt.PyJWKClient(keycloak.jwks_url)

    def verify(token):
        key = jwks.get_signing_key_from_jwt(token)
        return jwt.decode(token, key.key, algorithms=["RS256"], audience="orders-api", issuer=keycloak.issuer)

    ctx = server_context(pki / "ca.crt", pki / "server.crt", pki / "server.key")
    with MtlsOrdersServer(ctx, {"spiffe://secobs.test/bff"}, verify_token=verify) as srv:
        yield srv


@pytest.fixture(scope="module")
def bff(keycloak, orders, pki):
    env = {"BFF_ISSUER": keycloak.issuer, "BFF_REDIRECT_URI": REDIRECT, "BFF_ORDERS_URL": orders.url,
           "BFF_MTLS_DIR": str(pki)}
    with serve_python("oauth_bff_mtls.bff:app", cwd=LESSON / "python", env=env) as base:
        yield base


def test_alice_reads_orders_through_the_bff_and_never_sees_a_token(bff, orders):
    with new_browser() as browser:
        back = browser_login(browser, bff + "/bff/login", "alice", stop_prefix=REDIRECT)
        cb = browser.get(bff + "/bff/callback", params=query_of(back.headers["location"]))
        assert cb.status_code == 302
        cookie = cb.headers["set-cookie"]
        assert cookie.startswith("__Host-bff=") and "SameSite=strict" in cookie and "HttpOnly" in cookie
        me = browser.get(bff + "/bff/me").json()
        r = browser.get(bff + "/bff/api/orders")
        assert me["username"] == "alice"
        assert r.status_code == 200 and r.json()["caller"] == "spiffe://secobs.test/bff" and r.json()["user"] == "alice"
        assert "eyJ" not in cb.text + r.text + str(cb.headers) + str(r.headers)
    assert orders.seen[-1]["caller"] == "spiffe://secobs.test/bff"


def test_parallel_requests_with_an_expired_token_keep_the_session(keycloak):
    """The realm rotates refresh tokens and allows no reuse: two refreshes with one token would end alice's session."""
    now = [time.time()]
    cfg = BffConfig(keycloak.issuer, "orders-bff", client_secret("orders-bff"), REDIRECT, "http://127.0.0.1",
                    "https://orders.test")
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"orders": []})))
    app = create_app(cfg, upstream=upstream, clock=lambda: now[0])

    async def twice_five_at_once(sid):  # the second five fail if the first ones tripped Keycloak's reuse detection
        answers = []
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://127.0.0.1", timeout=30,
                                     cookies={"__Host-bff": sid}) as tab:
            for _ in range(2):
                now[0] += 290  # 10 s left: under the margin
                answers += await asyncio.gather(*(tab.get("/bff/api/orders") for _ in range(5)))
        return [r.status_code for r in answers]

    with TestClient(app, base_url="https://127.0.0.1") as tab, new_browser() as browser:
        to_keycloak = tab.get("/bff/login", follow_redirects=False)
        back = browser_login(browser, to_keycloak.headers["location"], "alice", stop_prefix=REDIRECT)
        assert tab.get("/bff/callback", params=query_of(back.headers["location"]), follow_redirects=False).status_code == 302
        (sid, session), = app.state.sessions.items()
        assert asyncio.run(twice_five_at_once(sid)) == [200] * 10
        assert session["refreshes"] == 2


def test_the_bff_without_a_session_gets_nothing(bff):
    with new_browser() as browser:
        assert browser.get(bff + "/bff/api/orders").status_code == 401


def test_java_bff_signs_alice_in_and_calls_the_orders_service_over_mtls(keycloak, orders, pki):
    bundle = "--spring.ssl.bundle.pem.bff."
    args = [f"--app.oidc.issuer={keycloak.issuer}", f"--app.orders-url={orders.url}",
            f"{bundle}keystore.certificate=file:{pki / 'bff.crt'}", f"{bundle}keystore.private-key=file:{pki / 'bff.key'}",
            f"{bundle}truststore.certificate=file:{pki / 'ca.crt'}"]
    with serve_java(LESSON / "java", *args) as app, new_browser() as browser:
        back = browser_login(browser, app + "/oauth2/authorization/keycloak", "alice", stop_prefix=app + "/login/")
        assert browser.get(back.headers["location"]).status_code == 302
        r = browser.get(app + "/api/orders")
        assert r.status_code == 200 and r.json()["caller"] == "spiffe://secobs.test/bff"
        assert "eyJ" not in r.text
        session = [c for c in browser.browser_jar if c.name == "BFFSESSION"]
        assert session and session[0].secure and session[0].has_nonstandard_attr("HttpOnly")
