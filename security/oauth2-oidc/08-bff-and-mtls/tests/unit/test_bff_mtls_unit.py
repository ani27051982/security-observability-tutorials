"""Unit tests for lesson 08: the BFF against a fake provider, cookie flags, CSRF, and mTLS with real TLS.

Author: Animesh Kumar Dubey
"""

import asyncio
import socket

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from oauth_testkit import FakeOP, RsaKey, query_of
from oauth_bff_mtls.bff import SESSION_COOKIE, BffConfig, app_from_env, config_from_env, create_app
from oauth_bff_mtls.certs import Ca, spiffe_id, thumbprint
from oauth_bff_mtls import mtls
from oauth_bff_mtls.mtls import MtlsOrdersServer, client_context, mtls_client, server_context

ISSUER = "http://op.test/realms/test"
ORIGIN = "https://testserver"


class Clock:
    now = 1_000_000.0

    def __call__(self):
        return self.now


class Upstream:
    def __init__(self, status=200):
        self.status, self.tokens = status, []

    def client(self):
        def handle(request):
            self.tokens.append(request.headers["authorization"])
            return httpx.Response(self.status, json={"orders": [{"id": 1}]})
        return httpx.AsyncClient(transport=httpx.MockTransport(handle))


class RoundTrip(httpx.AsyncBaseTransport):
    """An in-process provider answers without ever yielding; a real one takes a round trip, and other requests run.
    ``outage`` is what happens instead of an answer: an exception, or a status code from the load balancer in front."""

    def __init__(self, inner):
        self.inner, self.outage, self.failed = inner, None, 0

    async def handle_async_request(self, request):
        await asyncio.sleep(0.02)
        if self.outage is not None:
            self.failed += 1
            if isinstance(self.outage, Exception):
                raise self.outage
            return httpx.Response(self.outage, text="<html>try later</html>")
        return await self.inner.handle_async_request(request)


def make(upstream=None, clock=None):
    op = FakeOP(ISSUER, client_id="orders-bff", client_secret="bff-secret")
    cfg = BffConfig(ISSUER, "orders-bff", "bff-secret", "https://testserver/bff/callback", ORIGIN, "https://orders.test")
    up = upstream or Upstream()
    op.network = RoundTrip(op.transport())
    app = create_app(cfg, idp=op.network, upstream=up.client(), **({"clock": clock} if clock else {}))
    return op, up, TestClient(app, base_url="https://testserver")


def sign_in(op, browser):
    to_op = browser.get("/bff/login", follow_redirects=False)
    back = TestClient(op.app, base_url="http://op.test").get(to_op.headers["location"], follow_redirects=False)
    return to_op, browser.get("/bff/callback", params=query_of(back.headers["location"]), follow_redirects=False)


def test_sign_in_sets_a_host_prefixed_strict_cookie_and_no_token_reaches_the_browser():
    op, up, browser = make()
    to_op, cb = sign_in(op, browser)
    tx_cookie = to_op.headers["set-cookie"]
    assert "Path=/bff/callback" in tx_cookie and "SameSite=lax" in tx_cookie and "HttpOnly" in tx_cookie
    cookie = cb.headers["set-cookie"]
    assert cookie.startswith(SESSION_COOKIE + "=") and "Path=/" in cookie and "Domain" not in cookie
    assert all(flag in cookie for flag in ("Secure", "HttpOnly", "SameSite=strict"))
    pages = [to_op, cb, browser.get("/bff/me"), browser.get("/bff/api/orders")]
    assert pages[2].json()["username"] == "alice" and pages[3].json() == {"orders": [{"id": 1}]}
    session = next(iter(browser.app.state.sessions.values()))
    for secret in (session["access_token"], session["refresh_token"], session["id_token"]):
        assert all(secret not in p.text and secret not in str(p.headers) for p in pages)
    assert up.tokens == [f"Bearer {session['access_token']}"]  # the token went upstream, not to the browser
    assert op.token_requests[0]["code_verifier"] and "client_secret" not in op.token_requests[0]


def test_the_access_token_is_refreshed_30_s_before_expiry_and_rotation_is_kept():
    clock = Clock()
    op, up, browser = make(clock=clock)
    sign_in(op, browser)
    s = next(iter(browser.app.state.sessions.values()))
    first_rt = s["refresh_token"]
    clock.now += 269
    browser.get("/bff/api/orders")
    assert s.get("refreshes") is None
    clock.now += 2  # 271 s into a 300 s token
    browser.get("/bff/api/orders")
    assert s["refreshes"] == 1 and s["refresh_token"] != first_rt and op.token_requests[-1]["grant_type"] == "refresh_token"
    assert up.tokens[0] != up.tokens[1]


def in_parallel(browser, paths):
    """The same browser session, several requests at once (two tabs, or one page that loads three lists)."""
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=browser.app), base_url="https://testserver",
                                     cookies={SESSION_COOKIE: browser.cookies[SESSION_COOKIE]}) as tab:
            return await asyncio.gather(*(tab.get(p) for p in paths))
    return asyncio.run(run())


def test_parallel_requests_share_one_refresh():
    """A rotated refresh token works once: a second refresh with it is reuse, and the provider ends the session."""
    clock = Clock()
    op, up, browser = make(clock=clock)
    sign_in(op, browser)
    clock.now += 400  # expired for every tab at once
    answers = in_parallel(browser, ["/bff/api/orders"] * 5)
    assert [a.status_code for a in answers] == [200] * 5
    assert [r["grant_type"] for r in op.token_requests] == ["authorization_code", "refresh_token"]
    s = next(iter(browser.app.state.sessions.values()))
    assert set(up.tokens) == {f"Bearer {s['access_token']}"}  # every request used the new token
    assert browser.get("/bff/me").status_code == 200


def test_parallel_requests_do_not_retry_a_refresh_that_failed():
    clock = Clock()
    op, up, browser = make(clock=clock)
    sign_in(op, browser)
    op.refresh_tokens.clear()  # revoked at the IdP
    clock.now += 400
    assert [a.status_code for a in in_parallel(browser, ["/bff/api/orders"] * 5)] == [401] * 5
    assert [r["grant_type"] for r in op.token_requests] == ["authorization_code", "refresh_token"] and up.tokens == []


def test_sessions_do_not_wait_for_each_other():
    clock = Clock()
    op, up, browser = make(clock=clock)
    sign_in(op, browser)
    first = next(iter(browser.app.state.sessions.values()))
    other = TestClient(browser.app, base_url="https://testserver")
    sign_in(op, other)
    clock.now += 400

    async def run():
        async with first["lock"]:  # the first session's refresh hangs at the provider
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=browser.app), base_url="https://testserver",
                                         cookies={SESSION_COOKIE: other.cookies[SESSION_COOKIE]}) as tab:
                return await asyncio.wait_for(tab.get("/bff/api/orders"), 5)

    assert asyncio.run(run()).status_code == 200


def test_a_failed_refresh_ends_the_session():
    clock = Clock()
    op, _, browser = make(clock=clock)
    sign_in(op, browser)
    op.refresh_tokens.clear()  # revoked at the IdP
    clock.now += 400
    assert browser.get("/bff/api/orders").status_code == 401
    assert browser.get("/bff/me").status_code == 401


@pytest.mark.parametrize("outage", [httpx.ConnectError("refused"), httpx.ReadTimeout("no answer"), 503, 429, 401, 400],
                         ids=["refused", "timeout", "503", "429", "401: our own client secret is wrong", "400 without invalid_grant"])
def test_an_unavailable_provider_is_a_503_and_the_session_survives(outage):
    """Only invalid_grant says that the session is over. Anything else says nothing about the user."""
    clock = Clock()
    op, up, browser = make(clock=clock)
    sign_in(op, browser)
    clock.now += 400
    op.network.outage = outage
    page = TestClient(browser.app, base_url="https://testserver", cookies=dict(browser.cookies), raise_server_exceptions=False)
    r = page.get("/bff/api/orders")
    assert r.status_code == 503 and r.headers["retry-after"] == "5"
    assert r.json()["error"] == "identity provider unavailable, try again"
    assert page.get("/bff/me").status_code == 200 and up.tokens == []
    op.network.outage = None
    assert page.get("/bff/api/orders").status_code == 200  # nobody had to sign in again


def test_parallel_requests_do_not_wait_one_after_another_for_a_provider_that_is_down():
    clock = Clock()
    op, _, browser = make(clock=clock)
    sign_in(op, browser)
    clock.now += 400
    op.network.outage = httpx.ConnectTimeout("no answer")
    answers = in_parallel(browser, ["/bff/api/orders"] * 5)
    assert [a.status_code for a in answers] == [503] * 5
    assert op.network.failed == 1  # one timeout for all five, not five in a row
    assert browser.get("/bff/api/orders").status_code == 503
    assert op.network.failed == 2  # a request that comes later tries again


@pytest.mark.parametrize("path", ["/token", "/certs"])
def test_a_provider_that_goes_away_during_the_login_is_a_503(path):
    op, _, browser = make()

    async def half_up(request):
        if request.url.path.endswith(path):
            raise httpx.ConnectError("refused")
        return await op.transport().handle_async_request(request)

    op.network.inner = httpx.MockTransport(half_up)
    page = TestClient(browser.app, base_url="https://testserver", raise_server_exceptions=False)
    assert sign_in(op, page)[1].status_code == 503
    assert browser.app.state.sessions == {}


def test_an_error_page_with_status_200_from_the_provider_is_a_503_that_keeps_the_session():
    clock = Clock()
    op, _, browser = make(clock=clock)
    page = TestClient(browser.app, base_url="https://testserver", raise_server_exceptions=False)
    sign_in(op, page)
    working = op.network.inner
    op.network.inner = httpx.MockTransport(lambda request: httpx.Response(200, text="<html>maintenance</html>"))
    clock.now += 280
    assert page.get("/bff/api/orders").status_code == 503
    op.network.inner = working
    assert page.get("/bff/api/orders").status_code == 200


def test_abandoned_logins_and_idle_sessions_are_dropped():
    clock = Clock()
    op, _, browser = make(clock=clock)
    for _ in range(3):
        browser.get("/bff/login", follow_redirects=False)  # the user closed the tab at the provider's page
    late = browser.get("/bff/login", follow_redirects=False)
    assert len(browser.app.state.pending) == 4
    clock.now += 600
    back = TestClient(op.app, base_url="http://op.test").get(late.headers["location"], follow_redirects=False)
    assert browser.get("/bff/callback", params=query_of(back.headers["location"])).json()["error"] == "state mismatch"
    assert browser.app.state.pending == {}
    sign_in(op, browser)
    clock.now += 1799
    assert browser.get("/bff/me").status_code == 200  # used within 30 minutes: the session goes on
    clock.now += 1800
    assert browser.get("/bff/me").status_code == 401 and browser.app.state.sessions == {}
    sign_in(op, browser)
    clock.now += 1800
    browser.get("/bff/login", follow_redirects=False)  # nobody came back for it: the next login clears it away
    assert browser.app.state.sessions == {}


def test_a_state_that_is_not_ascii_is_a_mismatch_not_an_error():
    op, _, browser = make()
    browser.get("/bff/login", follow_redirects=False)
    page = TestClient(browser.app, base_url="https://testserver", cookies=dict(browser.cookies), raise_server_exceptions=False)
    r = page.get("/bff/callback", params={"state": "\u00e9", "code": "y"},
                 headers={"Cookie": f"bff_tx={next(iter(browser.app.state.pending))}"})
    assert (r.status_code, r.json()["error"]) == (400, "state mismatch")


def test_upstream_failures_are_502():
    op, _, browser = make(Upstream(status=500))
    sign_in(op, browser)
    assert browser.get("/bff/api/orders").status_code == 502

    async def boom(request):
        raise httpx.ConnectError("refused")
    up = Upstream()
    up.client = lambda: httpx.AsyncClient(transport=httpx.MockTransport(boom))
    op, _, browser = make(up)
    sign_in(op, browser)
    assert browser.get("/bff/api/orders").json()["detail"] == "ConnectError"
    up.client = lambda: httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>")))
    op, _, browser = make(up)
    sign_in(op, browser)
    page = TestClient(browser.app, base_url="https://testserver", cookies=dict(browser.cookies), raise_server_exceptions=False)
    assert page.get("/bff/api/orders").status_code == 502  # a proxy's error page is no answer either


def test_logout_needs_the_csrf_header_and_our_origin():
    op, _, browser = make()
    sign_in(op, browser)
    assert browser.post("/bff/logout").status_code == 403                                     # a cross-site form
    assert browser.post("/bff/logout", headers={"X-CSRF": "1", "Origin": "https://evil.test"}).status_code == 403
    r = browser.post("/bff/logout", headers={"X-CSRF": "1", "Origin": ORIGIN})
    assert r.json()["logged_out"] is True and "id_token_hint=" in r.json()["end_session"]
    assert browser.get("/bff/me").status_code == 401 and browser.get("/bff/api/orders").status_code == 401
    assert browser.post("/bff/logout", headers={"X-CSRF": "1", "Origin": ORIGIN}).json()["logged_out"] is False


@pytest.mark.parametrize("override, expect", [
    ({"nonce": "other"}, "ID token rejected: nonce"),
    ({"aud": "someone-else"}, "ID token rejected: InvalidAudienceError"),
])
def test_bad_id_tokens_are_refused(override, expect):
    op, _, browser = make()
    op.id_token_overrides = override
    assert sign_in(op, browser)[1].json()["error"] == expect


def test_unknown_key_state_and_token_errors():
    op, _, browser = make()
    op.signing_key = RsaKey(kid="other")
    assert sign_in(op, browser)[1].json()["error"] == "ID token rejected: StopIteration"
    op, _, browser = make()
    assert browser.get("/bff/callback", params={"state": "x", "code": "y"}).json()["error"] == "state mismatch"
    op.token_error = "invalid_grant"
    assert sign_in(op, browser)[1].json()["error"] == "token request failed"
    assert browser.get("/healthz").json() == {"status": "ok"}


def test_config_and_app_from_env(tmp_path):
    assert config_from_env({}).client_id == "orders-bff"
    ca = Ca()
    ca.write(tmp_path)
    ca.issue("bff").write(tmp_path, "bff")
    assert app_from_env({"BFF_MTLS_DIR": str(tmp_path)}).title == "orders BFF"


# --- mTLS, with real TLS on 127.0.0.1 ------------------------------------------------------------------
@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca, rogue = Ca(), Ca("rogue CA")
    paths = {"ca": ca.write(d), "rogue_ca": rogue.write(d, "rogue")}
    for name, issued in {"server": ca.issue("orders", server=True), "bff": ca.issue("bff"),
                         "batch": ca.issue("batch"), "rogue": rogue.issue("bff"),
                         "expired": ca.issue("bff", days=-0.001)}.items():
        paths[name] = issued.write(d, name)
        paths[name + "_der"] = issued.der
    return paths


def serve(pki, **kw):
    ctx = server_context(pki["ca"], *pki["server"])
    return MtlsOrdersServer(ctx, {"spiffe://secobs.test/bff"}, **kw)


def get(pki, url, who=None, ca="ca", **headers):
    with mtls_client(pki[ca], *(pki[who] if who else (None, None)), timeout=5) as c:
        return c.get(url + "/orders", headers=headers)


def test_the_allowed_service_gets_in(pki):
    with serve(pki) as srv:
        r = get(pki, srv.url, "bff")
        assert r.status_code == 200 and r.json()["caller"] == "spiffe://secobs.test/bff"


@pytest.mark.parametrize("who", [None, "rogue", "expired"])
def test_no_certificate_a_foreign_ca_or_an_expired_one_fails_the_handshake(pki, who):
    with serve(pki) as srv:
        with pytest.raises((httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError)):
            get(pki, srv.url, who)
        assert srv.seen == []  # no HTTP request was ever read


def test_a_client_that_says_nothing_does_not_block_the_others(pki):
    with serve(pki) as srv:
        host, port = srv.httpd.server_address
        with socket.create_connection((host, port)):  # a port scan, or a health check that only opens TCP
            with mtls_client(pki["ca"], *pki["bff"], timeout=2) as c:
                assert c.get(srv.url + "/orders").status_code == 200


def test_a_bug_in_the_service_is_still_reported(pki, monkeypatch, capsys):
    monkeypatch.setattr(mtls, "spiffe_id", lambda der: 1 / 0)
    with serve(pki) as srv, pytest.raises(httpx.RemoteProtocolError):
        get(pki, srv.url, "bff")
    assert "ZeroDivisionError" in capsys.readouterr().err  # only failed handshakes are quiet


def test_a_valid_certificate_of_another_service_is_403(pki):
    with serve(pki) as srv:
        r = get(pki, srv.url, "batch")
        assert r.status_code == 403 and r.json()["caller"] == "spiffe://secobs.test/batch"


def test_the_client_refuses_a_server_it_cannot_verify(pki):
    with serve(pki) as srv:
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            get(pki, srv.url, "bff", ca="rogue_ca")
        with mtls_client(pki["ca"], *pki["bff"]) as c:
            assert c.get(srv.url + "/healthz").status_code == 200


def test_certificate_bound_tokens(pki):
    key = RsaKey()

    def verify(token):
        return jwt.decode(token, key.private.public_key(), algorithms=["RS256"], options={"verify_aud": False})

    bff_thumb = thumbprint(pki["bff_der"])
    bound_to_bff = key.sign({"sub": "alice", "preferred_username": "alice", "cnf": {"x5t#S256": bff_thumb}})
    bound_to_batch = key.sign({"sub": "alice", "cnf": {"x5t#S256": thumbprint(pki["batch_der"])}})
    unbound = key.sign({"sub": "alice"})
    with serve(pki, verify_token=verify) as srv:
        assert get(pki, srv.url, "bff", Authorization=f"Bearer {bound_to_bff}").json()["user"] == "alice"
        r = get(pki, srv.url, "bff", Authorization=f"Bearer {bound_to_batch}")
        assert r.status_code == 401 and r.json()["detail"] == "token is bound to another certificate"
        assert get(pki, srv.url, "bff", Authorization=f"Bearer {unbound}").status_code == 200
        assert get(pki, srv.url, "bff").json()["detail"] == "bearer token required"
        assert get(pki, srv.url, "bff", Authorization="Bearer x.y.z").json()["detail"] == "DecodeError"
    with serve(pki, verify_token=verify, require_bound=True) as srv:
        assert get(pki, srv.url, "bff", Authorization=f"Bearer {unbound}").json()["detail"] == \
            "token is not certificate-bound"


def test_the_bff_calls_the_orders_service_over_mtls(pki):
    with serve(pki) as srv:
        op = FakeOP(ISSUER, client_id="orders-bff", client_secret="bff-secret")
        cfg = BffConfig(ISSUER, "orders-bff", "bff-secret", "https://testserver/bff/callback", ORIGIN, srv.url)
        upstream = httpx.AsyncClient(verify=client_context(pki["ca"], *pki["bff"]))
        with TestClient(create_app(cfg, idp=op.transport(), upstream=upstream), base_url="https://testserver") as b:
            sign_in(op, b)
            assert b.get("/bff/api/orders").json()["caller"] == "spiffe://secobs.test/bff"


def test_spiffe_id_and_thumbprint(pki):
    assert spiffe_id(pki["bff_der"]) == "spiffe://secobs.test/bff"
    assert len(thumbprint(pki["bff_der"])) == 43
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    ca_der = x509.load_pem_x509_certificate(pki["ca"].read_bytes()).public_bytes(serialization.Encoding.DER)
    assert spiffe_id(ca_der) is None  # the CA has no SAN
