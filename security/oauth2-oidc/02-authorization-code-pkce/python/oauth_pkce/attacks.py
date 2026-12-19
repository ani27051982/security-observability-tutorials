"""The attacks PKCE, state, nonce and exact redirect matching stop, run in-process.

Author: Animesh Kumar Dubey

Each function builds the mini authorization server and, where needed, the client app, plays the
attacker and the victim with test clients, and returns what happened as a plain dict (the unit
tests assert on it, the regression test stores it).

* ``code_interception``: a malicious app registered for the same custom URL scheme receives the
  code and redeems it (RFC 7636 section 1). PKCE makes the stolen code useless.
* ``login_csrf``: the attacker sends the victim to the client's callback with the attacker's own
  code; a client that does not check state (and does not use PKCE) logs the victim in as the
  attacker (RFC 9700 section 4.7).
* ``redirect_manipulation``: prefix matching of redirect URIs sends the code to another host.
* ``token_endpoint_checks``: code reuse, a different redirect_uri, a wrong verifier, PKCE downgrade.
* ``id_token_replay``: an ID token from another login (another nonce) in the token response.
"""

from __future__ import annotations

import json
import urllib.parse

import httpx
from fastapi.testclient import TestClient

from .authz_server import Settings, create_app
from .client import ClientConfig, create_client
from .pkce import new_verifier, s256

AS = "http://as.test"
CALLBACK = "http://127.0.0.1/callback"
MOBILE_CALLBACK = "com.example.app:/callback"


def _query(location: str) -> dict:
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))


def _authorize(as_browser: TestClient, user: str, **params) -> httpx.Response:
    return as_browser.get("/authorize", params={"response_type": "code", **params}, headers={"x-user": user},
                          follow_redirects=False)


class _Wire(httpx.AsyncBaseTransport):
    """The client's back channel to the AS: records token responses, can swap in another ID token."""

    def __init__(self, app):
        self.inner = httpx.ASGITransport(app=app)
        self.id_tokens: list[str] = []
        self.replace_id_token: str | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        resp = await self.inner.handle_async_request(request)
        if request.url.path != "/token":
            return resp
        body = json.loads(await resp.aread())
        if "id_token" in body:
            self.id_tokens.append(body["id_token"])
            if self.replace_id_token:
                body["id_token"] = self.replace_id_token
        return httpx.Response(resp.status_code, json=body)


def _client(as_app, wire: _Wire | None = None, **kw) -> tuple[TestClient, _Wire]:
    wire = wire or _Wire(as_app)
    cfg = ClientConfig(AS, AS + "/authorize", AS + "/token", AS + "/jwks", "web", CALLBACK, **kw)
    return TestClient(create_client(cfg, transport=wire), base_url="http://127.0.0.1"), wire


def browser_login(client: TestClient, as_browser: TestClient, user: str) -> httpx.Response:
    """The victim clicks Login, signs in as ``user``, and the browser follows the callback."""
    to_as = client.get("/login", follow_redirects=False).headers["location"]
    params = _query(to_as)
    back = _authorize(as_browser, user, **{k: v for k, v in params.items() if k != "response_type"})
    return client.get("/callback", params=_query(back.headers["location"]), follow_redirects=False)


def code_interception(client_uses_pkce: bool) -> dict:
    as_app = create_app(Settings(require_pkce=False))
    as_browser = TestClient(as_app, base_url=AS)
    verifier = new_verifier()
    params = {"client_id": "mobile", "redirect_uri": MOBILE_CALLBACK, "scope": "openid", "state": "s1"}
    if client_uses_pkce:
        params |= {"code_challenge": s256(verifier), "code_challenge_method": "S256"}
    code = _query(_authorize(as_browser, "alice", **params).headers["location"])["code"]
    # the malicious app got the redirect: it knows the public client_id and the redirect URI, not the verifier
    stolen = as_browser.post("/token", data={"grant_type": "authorization_code", "code": code,
                                             "redirect_uri": MOBILE_CALLBACK, "client_id": "mobile"})
    return {"client_uses_pkce": client_uses_pkce, "attacker_status": stolen.status_code,
            "attacker_got_tokens": stolen.status_code == 200,
            "detail": stolen.json().get("error_description", "tokens issued")}


def login_csrf(check_state: bool, use_pkce: bool, as_requires_pkce: bool = False) -> dict:
    as_app = create_app(Settings(require_pkce=as_requires_pkce))
    as_browser = TestClient(as_app, base_url=AS)
    victim, _ = _client(as_app, check_state=check_state, use_pkce=use_pkce)
    # the attacker signs in as mallory and stops before the callback; they send PKCE only if forced to
    params = {"client_id": "web", "redirect_uri": CALLBACK, "scope": "openid", "state": "attacker-state"}
    if as_requires_pkce:
        params |= {"code_challenge": s256(new_verifier()), "code_challenge_method": "S256"}
    code = _query(_authorize(as_browser, "mallory", **params).headers["location"])["code"]
    # ...then makes the victim's browser load the callback (an <img src>, a link in a mail)
    cb = victim.get("/callback", params={"code": code, "state": "attacker-state"}, follow_redirects=False)
    me = victim.get("/me")
    detail = "session started"
    if cb.status_code != 302:
        body = cb.json()
        detail = body.get("detail", {}).get("error_description") or body["error"]
    return {"check_state": check_state, "use_pkce": use_pkce, "as_requires_pkce": as_requires_pkce,
            "callback_status": cb.status_code,
            "victim_logged_in_as": me.json().get("name") if me.status_code == 200 else None, "detail": detail}


def redirect_manipulation(match: str) -> list[dict]:
    # prefix: how an origin-only registration (or a wildcard like https://app.example/*) behaves
    registered = "https://app.example" if match == "prefix" else "https://app.example/cb"
    settings = Settings(require_pkce=True, redirect_match=match, clients={"partner": [registered]})
    as_browser = TestClient(create_app(settings), base_url=AS)
    rows = []
    for uri in ("https://app.example/cb", "https://app.example.evil.example/steal",
                "https://app.example@evil.example/steal", "https://app.example/redirect?to=https://evil.example"):
        r = _authorize(as_browser, "alice", client_id="partner", redirect_uri=uri, scope="openid", state="s",
                       code_challenge=s256(new_verifier()), code_challenge_method="S256")
        lands = urllib.parse.urlsplit(r.headers["location"]).hostname if r.status_code == 302 else None
        rows.append({"redirect_uri": uri, "status": r.status_code, "code_sent_to_host": lands})
    return rows


def token_endpoint_checks() -> list[dict]:
    as_app = create_app(Settings(require_pkce=False))
    as_browser = TestClient(as_app, base_url=AS)
    verifier = new_verifier()

    def code(with_pkce: bool = True) -> str:
        p = {"client_id": "web", "redirect_uri": CALLBACK, "scope": "openid", "state": "s"}
        if with_pkce:
            p |= {"code_challenge": s256(verifier), "code_challenge_method": "S256"}
        return _query(_authorize(as_browser, "alice", **p).headers["location"])["code"]

    def redeem(c: str, **override) -> httpx.Response:
        form = {"grant_type": "authorization_code", "code": c, "redirect_uri": CALLBACK, "client_id": "web",
                "code_verifier": verifier, **override}
        return as_browser.post("/token", data={k: v for k, v in form.items() if v is not None})

    rows = []
    c = code()
    rows.append(("first use with the right verifier", redeem(c)))
    rows.append(("the same code again", redeem(c)))
    rows.append(("a different redirect_uri", redeem(code(), redirect_uri="http://127.0.0.1/other")))
    rows.append(("a wrong verifier", redeem(code(), code_verifier=new_verifier())))
    rows.append(("no verifier", redeem(code(), code_verifier=None)))
    rows.append(("another client's id", redeem(code(), client_id="mobile")))
    rows.append(("a verifier for a code issued without a challenge", redeem(code(with_pkce=False))))
    return [{"case": name, "status": r.status_code, "result": r.json().get("error_description", "tokens issued")}
            for name, r in rows]


def id_token_replay(check_nonce: bool) -> dict:
    as_app = create_app(Settings())
    as_browser = TestClient(as_app, base_url=AS)
    # an earlier login by mallory: her ID token was seen by the attacker (logs, a proxy, a mix-up)
    mallory_client, wire = _client(as_app)
    browser_login(mallory_client, as_browser, "mallory")
    old_token = wire.id_tokens[-1]
    # the victim's login, with the old ID token swapped into the token response
    victim, wire = _client(as_app, check_nonce=check_nonce)
    wire.replace_id_token = old_token
    cb = browser_login(victim, as_browser, "alice")
    me = victim.get("/me")
    return {"check_nonce": check_nonce, "callback_status": cb.status_code,
            "logged_in_as": me.json().get("name") if me.status_code == 200 else None,
            "detail": cb.json().get("error", "") if cb.status_code != 302 else "session started"}
