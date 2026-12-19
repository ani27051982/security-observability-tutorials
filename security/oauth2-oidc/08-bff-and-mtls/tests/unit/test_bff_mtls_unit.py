"""Unit tests for lesson 08: the BFF against a fake provider, cookie flags, CSRF, and mTLS with real TLS.

Author: Animesh Kumar Dubey
"""

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from oauth_testkit import FakeOP, RsaKey, query_of
from oauth_bff_mtls.bff import SESSION_COOKIE, BffConfig, app_from_env, config_from_env, create_app
from oauth_bff_mtls.certs import Ca, spiffe_id, thumbprint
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


def make(upstream=None, clock=None):
    op = FakeOP(ISSUER, client_id="orders-bff", client_secret="bff-secret")
    cfg = BffConfig(ISSUER, "orders-bff", "bff-secret", "https://testserver/bff/callback", ORIGIN, "https://orders.test")
    up = upstream or Upstream()
    app = create_app(cfg, idp=op.transport(), upstream=up.client(), **({"clock": clock} if clock else {}))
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


def test_a_failed_refresh_ends_the_session():
    clock = Clock()
    op, _, browser = make(clock=clock)
    sign_in(op, browser)
    op.refresh_tokens.clear()  # revoked at the IdP
    clock.now += 400
    assert browser.get("/bff/api/orders").status_code == 401
    assert browser.get("/bff/me").status_code == 401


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
