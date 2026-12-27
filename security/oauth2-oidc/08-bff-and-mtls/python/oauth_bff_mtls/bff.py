"""Backend-for-frontend: the single-page app talks to this server with a cookie; tokens stay here.

Author: Animesh Kumar Dubey

A SPA that holds access and refresh tokens in JavaScript loses them to any XSS on the page (and
to every browser extension with page access). The BFF pattern (RFC 10017, "OAuth 2.0 for
Browser-Based Applications", section 6.1) moves the OAuth client to a server:

    GET  /bff/login      confidential client + PKCE; the transaction cookie is Lax (it must come back
                         on the cross-site redirect from the IdP), path-scoped to /bff/callback
    GET  /bff/callback   state, code exchange, ID token check; tokens go into the server-side
                         session; the browser gets ``__Host-bff``: Secure, HttpOnly, SameSite=Strict,
                         Path=/, no Domain (the __Host- prefix makes the browser enforce the last two)
    GET  /bff/me         who is signed in (never a token)
    GET  /bff/api/orders the BFF adds the access token (refreshing it 30 s before expiry, once per session
                         however many requests need it, keeping the rotated refresh token) and calls the
                         orders service over mutual TLS. A refused refresh (invalid_grant) ends the session
                         with 401; an identity provider that is down is a 503 and the session stays
    POST /bff/logout     state-changing, so it needs ``X-CSRF: 1`` (a custom header a cross-site form
                         cannot send, and that a cross-site fetch cannot add without a CORS preflight)
                         and a matching Origin
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import secrets
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from .mtls import client_context

SESSION_COOKIE = "__Host-bff"
TX_COOKIE = "bff_tx"
REFRESH_MARGIN_S = 30
LOGIN_TTL_S = 600        # as long as the transaction cookie lives
SESSION_IDLE_S = 1800    # a session nobody used for 30 minutes ends, with its tokens


class IdpUnavailable(Exception):
    """No usable answer from the identity provider. That says nothing about the user's session."""


@dataclass
class BffConfig:
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    app_origin: str
    orders_url: str
    scope: str = "openid orders.read"

    @property
    def oidc(self) -> str:
        return self.issuer + "/protocol/openid-connect"


def config_from_env(env=os.environ) -> BffConfig:
    return BffConfig(issuer=env.get("BFF_ISSUER", "http://127.0.0.1:8080/realms/oauth2-oidc"),
                     client_id=env.get("BFF_CLIENT_ID", "orders-bff"),
                     client_secret=env.get("BFF_CLIENT_SECRET", "dev-only-not-a-secret-orders-bff"),
                     redirect_uri=env.get("BFF_REDIRECT_URI", "http://127.0.0.1/bff/callback"),
                     app_origin=env.get("BFF_APP_ORIGIN", "http://127.0.0.1:8408"),
                     orders_url=env.get("BFF_ORDERS_URL", "https://127.0.0.1:8448"))


def create_app(cfg: BffConfig, idp: httpx.AsyncBaseTransport | None = None,
               upstream: httpx.AsyncClient | None = None, clock=time.time) -> FastAPI:
    app = FastAPI(title="orders BFF")
    pending: dict[str, dict] = {}
    sessions: dict[str, dict] = {}
    app.state.sessions, app.state.pending = sessions, pending
    upstream = upstream or httpx.AsyncClient(timeout=10)

    async def idp_request(method: str, path: str, **kw) -> httpx.Response:
        try:
            async with httpx.AsyncClient(transport=idp, timeout=10) as c:
                r = await c.request(method, cfg.oidc + path, **kw)
        except httpx.HTTPError as e:
            raise IdpUnavailable(type(e).__name__) from e
        if r.status_code not in (200, 400):  # 5xx, 429, or a 401 because our own client secret is wrong
            raise IdpUnavailable(f"HTTP {r.status_code}")
        try:
            if r.status_code == 200:
                r.json()
        except ValueError as e:  # the load balancer's error page
            raise IdpUnavailable("no JSON answer") from e
        return r

    async def token_request(form: dict) -> httpx.Response:
        return await idp_request("POST", "/token", data=form, auth=(cfg.client_id, cfg.client_secret))

    @app.exception_handler(IdpUnavailable)
    def idp_unavailable(_request: Request, e: IdpUnavailable) -> JSONResponse:
        return JSONResponse({"error": "identity provider unavailable, try again", "detail": str(e)}, 503,
                            {"Retry-After": "5"})

    def drop_stale() -> None:
        """Logins nobody finished and sessions nobody used any more; run at every login."""
        for kept, field, ttl in ((pending, "created", LOGIN_TTL_S), (sessions, "last_seen", SESSION_IDLE_S)):
            for key in [k for k, v in list(kept.items()) if clock() - v[field] >= ttl]:
                kept.pop(key, None)

    def store_tokens(s: dict, tokens: dict) -> None:
        s["access_token"] = tokens["access_token"]
        s["refresh_token"] = tokens.get("refresh_token", s.get("refresh_token"))
        s["expires_at"] = clock() + int(tokens.get("expires_in", 60))

    def expiring(s: dict) -> bool:
        return clock() > s["expires_at"] - REFRESH_MARGIN_S

    async def refresh(sid: str, s: dict) -> bool:
        """One refresh at a time per session; False when the session is over."""
        outages = s["outages"]
        async with s["lock"]:  # two refreshes with one rotated token are reuse, and the IdP revokes the whole session
            if sid not in sessions:  # the request before us in the queue was refused, or the user logged out
                return False
            if expiring(s):  # not refreshed while we waited for the lock
                if s["outages"] != outages:  # it failed while we waited: do not wait for the same timeout again
                    raise IdpUnavailable("the refresh this request waited for failed")
                try:
                    r = await token_request({"grant_type": "refresh_token", "refresh_token": s["refresh_token"]})
                    if r.status_code == 400 and "invalid_grant" not in r.text:
                        raise IdpUnavailable("HTTP 400")
                except IdpUnavailable:
                    s["outages"] += 1
                    raise
                if r.status_code == 400:  # invalid_grant: expired, revoked or used before
                    sessions.pop(sid, None)
                    return False
                store_tokens(s, r.json())
                s["refreshes"] = s.get("refreshes", 0) + 1
            return True

    def session_of(request: Request) -> dict | None:
        sid = request.cookies.get(SESSION_COOKIE, "")
        s = sessions.get(sid)
        if s is None or clock() - s["last_seen"] >= SESSION_IDLE_S:
            sessions.pop(sid, None)
            return None
        s["last_seen"] = clock()
        return s

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/bff/login")
    def login():
        state, nonce, verifier = (secrets.token_urlsafe(16) for _ in range(3))
        verifier += secrets.token_urlsafe(32)
        drop_stale()
        pending[state] = {"nonce": nonce, "verifier": verifier, "created": clock()}
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = {"response_type": "code", "client_id": cfg.client_id, "redirect_uri": cfg.redirect_uri, "scope": cfg.scope,
             "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
        resp = RedirectResponse(cfg.oidc + "/auth?" + urllib.parse.urlencode(q), 302)
        resp.set_cookie(TX_COOKIE, state, max_age=LOGIN_TTL_S, path="/bff/callback", secure=True, httponly=True, samesite="lax")
        return resp

    @app.get("/bff/callback")
    async def callback(request: Request):
        state = request.cookies.get(TX_COOKIE, "")
        drop_stale()  # a browser may keep the transaction cookie longer than it was told to
        tx = pending.pop(state, None)
        if tx is None or not hmac.compare_digest(request.query_params.get("state", "").encode(), state.encode()):
            return JSONResponse({"error": "state mismatch"}, 400)
        r = await token_request({"grant_type": "authorization_code", "code": request.query_params.get("code", ""),
                                 "redirect_uri": cfg.redirect_uri, "code_verifier": tx["verifier"]})
        if r.status_code != 200:
            return JSONResponse({"error": "token request failed"}, 400)
        tokens = r.json()
        keys = jwt.PyJWKSet.from_dict((await idp_request("GET", "/certs")).json())
        try:
            kid = jwt.get_unverified_header(tokens["id_token"]).get("kid")
            key = next(k for k in keys.keys if k.key_id == kid)
            claims = jwt.decode(tokens["id_token"], key.key, algorithms=["RS256"], audience=cfg.client_id,
                                issuer=cfg.issuer, leeway=30)
        except (StopIteration, jwt.InvalidTokenError) as e:
            return JSONResponse({"error": f"ID token rejected: {type(e).__name__}"}, 401)
        if not hmac.compare_digest(claims.get("nonce", ""), tx["nonce"]):
            return JSONResponse({"error": "ID token rejected: nonce"}, 401)
        sid = secrets.token_urlsafe(32)
        sessions[sid] = {"sub": claims["sub"], "username": claims.get("preferred_username"),
                         "id_token": tokens["id_token"], "lock": asyncio.Lock(), "outages": 0,
                         "last_seen": clock()}
        store_tokens(sessions[sid], tokens)
        resp = RedirectResponse("/", 302)
        resp.set_cookie(SESSION_COOKIE, sid, path="/", secure=True, httponly=True, samesite="strict")
        resp.delete_cookie(TX_COOKIE, path="/bff/callback")
        return resp

    @app.get("/bff/me")
    def me(request: Request):
        s = session_of(request)
        if s is None:
            return JSONResponse({"error": "not signed in"}, 401)
        return {"sub": s["sub"], "username": s["username"]}

    @app.get("/bff/api/orders")
    async def orders(request: Request):
        s = session_of(request)
        if s is None:
            return JSONResponse({"error": "not signed in"}, 401)
        if expiring(s) and not await refresh(request.cookies[SESSION_COOKIE], s):
            return JSONResponse({"error": "session expired, sign in again"}, 401)
        try:
            r = await upstream.get(cfg.orders_url + "/orders", headers={"Authorization": f"Bearer {s['access_token']}"})
        except httpx.HTTPError as e:
            return JSONResponse({"error": "orders service unreachable", "detail": type(e).__name__}, 502)
        try:
            return JSONResponse(r.json(), r.status_code if r.status_code < 500 else 502)
        except ValueError:  # a proxy's HTML page
            return JSONResponse({"error": "orders service gave no JSON answer", "detail": f"HTTP {r.status_code}"}, 502)

    @app.post("/bff/logout")
    def logout(request: Request):
        if request.headers.get("x-csrf") != "1" or request.headers.get("origin") != cfg.app_origin:
            return JSONResponse({"error": "missing CSRF header or foreign Origin"}, 403)
        s = sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)
        resp = JSONResponse({"logged_out": s is not None, "end_session": cfg.oidc + "/logout?" + urllib.parse.urlencode(
            {"id_token_hint": s["id_token"], "client_id": cfg.client_id}) if s else None})
        resp.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return resp

    return app


def app_from_env(env=os.environ) -> FastAPI:
    """With BFF_MTLS_DIR set (ca.crt, bff.crt, bff.key), the BFF calls the orders service over mTLS."""
    folder = env.get("BFF_MTLS_DIR")
    upstream = None
    if folder:
        d = Path(folder)
        upstream = httpx.AsyncClient(verify=client_context(d / "ca.crt", d / "bff.crt", d / "bff.key"), timeout=10)
    return create_app(config_from_env(env), upstream=upstream)


app = app_from_env()
