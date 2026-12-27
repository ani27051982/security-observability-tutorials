"""Shared test helpers for the OAuth2 and OIDC lessons: test keys, a fake JWKS server, Keycloak.

Author: Animesh Kumar Dubey

* ``RsaKey``: an RSA key made in the test, its public JWK, and ``sign()`` for tokens.
* ``FakeIdP``: a tiny in-process HTTP server (a thread on 127.0.0.1) that serves a discovery
  document, a JWKS and any JSON route a test adds, and counts the hits. Unit tests use it so that
  the real JWKS clients (PyJWT's ``PyJWKClient``, Spring's ``NimbusJwtDecoder``) fetch keys over
  real HTTP without Keycloak.
* ``keycloak()``: the shared realm (``../_realm``) in ``keycloak/keycloak:26.8.3``, imported at
  start. Set ``OAUTH2_OIDC_KEYCLOAK_URL`` to reuse a Keycloak you already started with that realm.
* ``browser_login()``: walks Keycloak's HTML login form with httpx, the way a browser would,
  and stops at the redirect back to the client so the test can read ``code`` and ``state``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from cryptography.hazmat.primitives.asymmetric import rsa

SECTION = Path(__file__).resolve().parent.parent
REALM_DIR = SECTION / "_realm"
KEYCLOAK_IMAGE = "keycloak/keycloak:26.8.3"
OPA_IMAGE = "openpolicyagent/opa:1.23.3-static"
REALM = "oauth2-oidc"
# Demo value from the test realm: every user's password and the prefix of every client secret.
DEMO_PASSWORD = "dev-only-not-a-secret"


def client_secret(client_id: str) -> str:
    """The demo secret the test realm gives a confidential client."""
    return f"{DEMO_PASSWORD}-{client_id}"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# keys and tokens made in the test
# ---------------------------------------------------------------------------
@dataclass
class RsaKey:
    kid: str = field(default_factory=lambda: "test-" + uuid.uuid4().hex[:8])
    private: Any = field(default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048))

    def jwk(self) -> dict:
        data = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key()))
        return {**data, "kid": self.kid, "alg": "RS256", "use": "sig"}

    def sign(self, claims: dict, headers: dict | None = None, alg: str = "RS256") -> str:
        return jwt.encode(claims, self.private, algorithm=alg, headers={"kid": self.kid, **(headers or {})})


def jwks(*keys: RsaKey) -> dict:
    return {"keys": [k.jwk() for k in keys]}


# ---------------------------------------------------------------------------
# a fake identity provider: discovery, JWKS and any JSON route, over real HTTP
# ---------------------------------------------------------------------------
Route = Callable[[str, dict, bytes], tuple[int, Any]]


class FakeIdP:
    """Serve JSON routes on 127.0.0.1; ``routes[path]`` is a dict or a callable(method, headers, body).

    A payload of type bytes is sent as it is."""

    def __init__(self) -> None:
        self.routes: dict[str, Any] = {}
        self.hits: dict[str, int] = {}
        self.requests: list[tuple[str, str, bytes]] = []
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep test output clean
                pass

            def _serve(self, method: str) -> None:
                path = urllib.parse.urlsplit(self.path).path
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                idp.hits[path] = idp.hits.get(path, 0) + 1
                idp.requests.append((method, self.path, body))
                route = idp.routes.get(path)
                if route is None:
                    status, payload = 404, {"error": "not_found"}
                elif callable(route):
                    status, payload = route(method, dict(self.headers), body)
                else:
                    status, payload = 200, route
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._serve("GET")

            def do_POST(self):
                self._serve("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def __enter__(self) -> "FakeIdP":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()

    def serve_jwks(self, *keys: RsaKey, issuer: str | None = None) -> None:
        self.routes["/jwks"] = jwks(*keys)
        iss = issuer or self.url
        self.routes["/.well-known/openid-configuration"] = {
            "issuer": iss, "jwks_uri": self.url + "/jwks", "token_endpoint": self.url + "/token",
            "authorization_endpoint": self.url + "/authorize", "userinfo_endpoint": self.url + "/userinfo",
            "end_session_endpoint": self.url + "/logout",
            "id_token_signing_alg_values_supported": ["RS256"],
        }


# ---------------------------------------------------------------------------
# Keycloak with the shared realm
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Keycloak:
    base: str
    realm: str = REALM

    @property
    def issuer(self) -> str:
        return f"{self.base}/realms/{self.realm}"

    @property
    def oidc(self) -> str:
        return f"{self.issuer}/protocol/openid-connect"

    @property
    def token_url(self) -> str:
        return self.oidc + "/token"

    @property
    def auth_url(self) -> str:
        return self.oidc + "/auth"

    @property
    def device_url(self) -> str:
        return self.oidc + "/auth/device"

    @property
    def jwks_url(self) -> str:
        return self.oidc + "/certs"

    @property
    def userinfo_url(self) -> str:
        return self.oidc + "/userinfo"

    @property
    def logout_url(self) -> str:
        return self.oidc + "/logout"

    @property
    def discovery_url(self) -> str:
        return self.issuer + "/.well-known/openid-configuration"


def _docker(*args: str, check: bool = True, timeout: float = 600) -> subprocess.CompletedProcess:
    proc = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)} failed:\n{proc.stdout}\n{proc.stderr}")
    return proc


def _wait_discovery(kc: Keycloak, timeout: float, name: str | None) -> None:
    deadline, last = time.monotonic() + timeout, ""
    while time.monotonic() < deadline:
        try:
            r = httpx.get(kc.discovery_url, timeout=5)
            if r.status_code == 200:
                return
            last = f"status {r.status_code}"
        except httpx.HTTPError as e:
            last = str(e)
        time.sleep(1)
    logs = _docker("logs", name, check=False).stdout[-3000:] if name else ""
    raise AssertionError(f"Keycloak did not serve {kc.discovery_url} in {timeout}s ({last})\n{logs}")


@contextlib.contextmanager
def keycloak(timeout: float = 240) -> Iterator[Keycloak]:
    """Start Keycloak with the shared realm imported (or reuse $OAUTH2_OIDC_KEYCLOAK_URL)."""
    reuse = os.environ.get("OAUTH2_OIDC_KEYCLOAK_URL")
    if reuse:
        kc = Keycloak(reuse.rstrip("/"))
        _wait_discovery(kc, 30, None)
        yield kc
        return
    from testkit import free_port, need

    need("docker")
    name, port = f"oauth2-oidc-kc-{uuid.uuid4().hex[:8]}", free_port()
    _docker("create", "--name", name, "-p", f"127.0.0.1:{port}:8080",
            "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={DEMO_PASSWORD}",
            KEYCLOAK_IMAGE, "start-dev", "--import-realm")
    try:
        # docker cp (not a bind mount) so this also works with a remote Docker daemon
        _docker("cp", str(REALM_DIR), f"{name}:/opt/keycloak/data/import")
        _docker("start", name)
        kc = Keycloak(f"http://127.0.0.1:{port}")
        _wait_discovery(kc, timeout, name)
        yield kc
    finally:
        _docker("rm", "-f", name, check=False)


# ---------------------------------------------------------------------------
# a browser, as far as OAuth is concerned
# ---------------------------------------------------------------------------
_FORM = re.compile(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', re.S)


def new_browser(**kw: Any) -> httpx.Client:
    """An httpx client that keeps cookies like a browser on 127.0.0.1.

    Browsers treat 127.0.0.1 as a secure context and send ``Secure`` cookies to it over plain
    HTTP; Keycloak's login cookies are ``Secure; SameSite=None``. httpx's own jar only sends them
    over HTTPS, so this client keeps a jar that lists ``http`` as a secure protocol and sets the
    ``Cookie`` header itself (request and response hooks).
    """
    jar = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(secure_protocols=("https", "wss", "http")))

    def add(request: httpx.Request) -> None:
        request.headers.pop("cookie", None)
        httpx.Cookies(jar).set_cookie_header(request)

    def store(response: httpx.Response) -> None:
        httpx.Cookies(jar).extract_cookies(response)

    client = httpx.Client(timeout=kw.pop("timeout", 20), event_hooks={"request": [add], "response": [store]}, **kw)
    client.browser_jar = jar  # type: ignore[attr-defined]
    return client


def login_form_action(page: str) -> str | None:
    m = _FORM.search(page)
    return html.unescape(m.group(1)) if m else None


def browser_login(browser: httpx.Client, url: str, username: str, password: str = DEMO_PASSWORD,
                  stop_prefix: str = "http://127.0.0.1", max_hops: int = 15) -> httpx.Response:
    """Follow ``url`` like a browser, fill Keycloak's login form, stop at the redirect to the client.

    Returns the last response: a 302 whose Location starts with ``stop_prefix`` (the client's
    redirect URI with ``code`` and ``state``), or whatever page Keycloak showed instead.
    """
    resp = browser.get(url)
    logged_in = False
    for _ in range(max_hops):
        if resp.is_redirect:
            loc = str(resp.next_request.url) if resp.next_request else resp.headers["location"]
            if loc.startswith(stop_prefix) and "/realms/" not in loc:
                return resp
            resp = browser.get(loc)
            continue
        action = login_form_action(resp.text)
        if action and not logged_in:
            logged_in = True
            resp = browser.post(action, data={"username": username, "password": password, "credentialId": ""})
            continue
        return resp
    raise AssertionError(f"too many redirects from {url}")


_CONSENT = re.compile(r'<form[^>]*action="([^"]*login-actions/consent[^"]*)"[^>]*>(.*?)</form>', re.S)


def answer_consent(browser: httpx.Client, page: httpx.Response, accept: bool = True) -> httpx.Response:
    """Press Yes (or No) on Keycloak's "Grant Access to <client>" page (the device flow asks)."""
    m = _CONSENT.search(page.text)
    assert m, f"no consent form on the page: {page.text[:300]}"
    action = urllib.parse.urljoin(str(page.url), html.unescape(m.group(1)))
    code = re.search(r'name="code" value="([^"]+)"', m.group(2)).group(1)
    return browser.post(action, data={"code": code, "accept" if accept else "cancel": ""})


def query_of(location: str) -> dict[str, str]:
    """The query parameters of a redirect (``code``, ``state``, ``error``) as a flat dict."""
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))


def pkce_pair() -> tuple[str, str]:
    verifier = b64url(secrets.token_bytes(32))
    return verifier, b64url(hashlib.sha256(verifier.encode()).digest())


def user_tokens(kc: Keycloak, client_id: str, username: str, scope: str = "openid",
                redirect_uri: str = "http://127.0.0.1/callback", secret: str | None = None) -> dict:
    """A user's tokens from the authorization code flow with PKCE, logged in through the HTML form."""
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    params = {"client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri, "scope": scope,
              "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    with new_browser() as browser:
        resp = browser_login(browser, kc.auth_url + "?" + urllib.parse.urlencode(params), username)
        assert resp.is_redirect, f"login did not redirect back: {resp.status_code} {resp.text[:500]}"
        q = query_of(resp.headers["location"])
    assert q.get("state") == state and "code" in q, q
    form = {"grant_type": "authorization_code", "code": q["code"], "redirect_uri": redirect_uri,
            "code_verifier": verifier, "client_id": client_id}
    auth = (client_id, secret) if secret else None
    r = httpx.post(kc.token_url, data=form, auth=auth, timeout=20)
    assert r.status_code == 200, r.text
    return r.json()


def service_token(kc: Keycloak, client_id: str, scope: str | None = None) -> dict:
    data = {"grant_type": "client_credentials", **({"scope": scope} if scope else {})}
    r = httpx.post(kc.token_url, data=data, auth=(client_id, client_secret(client_id)), timeout=20)
    assert r.status_code == 200, r.text
    return r.json()


def claims_of(token: str) -> dict:
    """The payload of a JWT without checking it (for assertions on what Keycloak put in)."""
    return jwt.decode(token, options={"verify_signature": False})


# ---------------------------------------------------------------------------
# a fake OpenID provider as an ASGI app (for httpx.ASGITransport in unit tests)
# ---------------------------------------------------------------------------
class FakeOP:
    """Discovery, JWKS, /authorize, /token, /userinfo and /logout, signing with a key made in the test.

    ``user`` is who signs in at /authorize. Tests bend the provider through attributes:
    ``id_token_overrides`` (claims to change or, with value ``None``, remove), ``signing_key``
    (sign with another key), ``userinfo_overrides``, ``discovery_overrides``, ``token_error``.
    """

    def __init__(self, issuer: str = "http://op.test/realms/test", client_id: str = "oidc-web",
                 client_secret: str = "test-secret", user: str = "alice", access_token_lifetime: int = 300) -> None:
        self.issuer, self.client_id, self.client_secret, self.user = issuer, client_id, client_secret, user
        self.key = RsaKey(kid="op-1")
        self.signing_key: RsaKey | None = None
        self.id_token_overrides: dict = {}
        self.userinfo_overrides: dict = {}
        self.discovery_overrides: dict = {}
        self.token_error: str | None = None
        self.access_token_lifetime = access_token_lifetime
        self.codes: dict[str, dict] = {}
        self.refresh_tokens: dict[str, dict] = {}
        self.token_requests: list[dict] = []
        self.logouts: list[dict] = []
        op = self
        path = urllib.parse.urlsplit(issuer).path
        app = FastAPI()

        @app.get(path + "/.well-known/openid-configuration")
        def discovery():
            base = op.issuer + "/protocol/openid-connect"
            return {"issuer": op.issuer, "authorization_endpoint": base + "/auth", "token_endpoint": base + "/token",
                    "userinfo_endpoint": base + "/userinfo", "jwks_uri": base + "/certs",
                    "end_session_endpoint": base + "/logout", **op.discovery_overrides}

        @app.get(path + "/protocol/openid-connect/certs")
        def certs():
            return jwks(op.key)

        @app.get(path + "/protocol/openid-connect/auth")
        def authorize(request: Request):
            q = dict(request.query_params)
            code = secrets.token_urlsafe(12)
            op.codes[code] = q
            back = {"code": code, "state": q.get("state", ""), "iss": op.issuer}
            return RedirectResponse(q["redirect_uri"] + "?" + urllib.parse.urlencode(back), 302)

        @app.post(path + "/protocol/openid-connect/token")
        async def token(request: Request):
            form = dict(urllib.parse.parse_qsl((await request.body()).decode()))
            op.token_requests.append(form)
            basic = request.headers.get("authorization", "")
            expected = "Basic " + base64.b64encode(f"{op.client_id}:{op.client_secret}".encode()).decode()
            if basic != expected and form.get("client_secret") != op.client_secret:
                return JSONResponse({"error": "invalid_client"}, status_code=401)
            if op.token_error:
                return JSONResponse({"error": op.token_error}, status_code=400)
            if form.get("grant_type") == "refresh_token":
                q = op.refresh_tokens.pop(form.get("refresh_token", ""), None)
                if q is None:
                    return JSONResponse({"error": "invalid_grant"}, status_code=400)
                return op.issue(q)
            q = op.codes.pop(form.get("code", ""), None)
            if q is None:
                return JSONResponse({"error": "invalid_grant", "error_description": "Code not valid"}, status_code=400)
            challenge = b64url(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
            if q.get("code_challenge") and challenge != q["code_challenge"]:
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE"}, status_code=400)
            return op.issue(q)

        @app.get(path + "/protocol/openid-connect/userinfo")
        def userinfo(request: Request):
            return {"sub": op.user + "-id", "preferred_username": op.user, "email": f"{op.user}@example.test",
                    "name": op.user.title(), **op.userinfo_overrides}

        @app.get(path + "/protocol/openid-connect/logout")
        def logout(request: Request):
            op.logouts.append(dict(request.query_params))
            return {"logged_out": True}

        self.app = app

    def issue(self, q: dict) -> dict:
        now = int(time.time())
        access = (self.signing_key or self.key).sign(
            {"iss": self.issuer, "sub": self.user + "-id", "aud": "orders-api", "azp": self.client_id,
             "scope": q.get("scope", ""), "iat": now, "exp": now + self.access_token_lifetime,
             "jti": secrets.token_hex(8)})
        claims = {"iss": self.issuer, "aud": self.client_id, "azp": self.client_id, "sub": self.user + "-id",
                  "iat": now, "exp": now + 300, "auth_time": now, "nonce": q.get("nonce"),
                  "at_hash": base64.urlsafe_b64encode(hashlib.sha256(access.encode()).digest()[:16]).rstrip(b"=").decode(),
                  "preferred_username": self.user}
        for k, v in self.id_token_overrides.items():
            if v is None:
                claims.pop(k, None)
            else:
                claims[k] = v
        refresh = secrets.token_urlsafe(16)
        self.refresh_tokens[refresh] = q
        return {"access_token": access, "token_type": "Bearer", "expires_in": self.access_token_lifetime,
                "refresh_token": refresh, "scope": q.get("scope", ""),
                "id_token": (self.signing_key or self.key).sign(claims)}

    def transport(self) -> httpx.ASGITransport:
        return httpx.ASGITransport(app=self.app)


# ---------------------------------------------------------------------------
# a lesson's Spring Boot app as a real process
# ---------------------------------------------------------------------------
_BUILT: dict[str, Path] = {}


def java_jar(java_dir: Path) -> Path:
    """Package ``<lesson>/java`` once per test session (tests skipped) and return the jar."""
    from testkit import ROOT, need, sh

    key = str(java_dir)
    if key not in _BUILT:
        need("mvn")
        need("java")
        sh(["mvn", "-B", "-q", "-ntp", "-f", str(ROOT / "java-parent" / "pom.xml"), "install"], timeout=900)
        sh(["mvn", "-B", "-q", "-ntp", "-f", str(java_dir / "pom.xml"), "-DskipTests", "package"], timeout=900)
        jars = [p for p in (java_dir / "target").glob("*.jar") if not p.name.endswith("-plain.jar")]
        assert len(jars) == 1, jars
        _BUILT[key] = jars[0]
    return _BUILT[key]


@contextlib.contextmanager
def serve_java(java_dir: Path, *args: str, health: str = "/healthz", timeout: float = 120) -> Iterator[str]:
    """Run the lesson's jar on a free port with ``--key=value`` args; yield the base URL."""
    from testkit import free_port

    jar = java_jar(java_dir)
    port = free_port()
    proc = subprocess.Popen(["java", "-jar", str(jar), f"--server.port={port}", "--server.address=127.0.0.1", *args],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                if httpx.get(base + health, timeout=2).status_code < 500:
                    break
            except httpx.HTTPError:
                pass
            if proc.poll() is not None or time.monotonic() > deadline:
                proc.kill()
                raise AssertionError(f"{jar.name} did not start:\n{proc.communicate(timeout=10)[0][-4000:]}")
            time.sleep(0.5)
        yield base
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
