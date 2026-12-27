"""A web client doing the authorization code flow by hand: PKCE, state and nonce, each switchable.

Author: Animesh Kumar Dubey

    GET /login      make state, nonce and a PKCE verifier; keep them server-side under a random
                    transaction id (the ``oauth_tx`` cookie); redirect to the authorization endpoint
    GET /callback   check state against the transaction (single use), redeem the code with the
                    verifier, check the ID token (signature, iss, aud, exp, nonce), start a session
    GET /me         who is logged in

``check_state=False`` and ``use_pkce=False`` turn this into the vulnerable client of the attacks:
a callback that accepts any code is how login CSRF logs a victim in as the attacker.
"""

from __future__ import annotations

import hmac
import os
import secrets
import time
import urllib.parse
from dataclasses import dataclass

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from .pkce import new_verifier, s256

TX_TTL_S = 600


@dataclass
class ClientConfig:
    issuer: str
    authorize_url: str
    token_url: str
    jwks_url: str
    client_id: str
    redirect_uri: str
    scope: str = "openid"
    client_secret: str | None = None
    use_pkce: bool = True
    check_state: bool = True
    check_nonce: bool = True

    @classmethod
    def keycloak(cls, base: str, realm: str, client_id: str, redirect_uri: str, **kw) -> "ClientConfig":
        iss = f"{base.rstrip('/')}/realms/{realm}"
        oidc = iss + "/protocol/openid-connect"
        return cls(iss, oidc + "/auth", oidc + "/token", oidc + "/certs", client_id, redirect_uri, **kw)

    @classmethod
    def from_env(cls, env=os.environ) -> "ClientConfig":
        return cls.keycloak(env.get("KEYCLOAK_URL", "http://127.0.0.1:8080"), env.get("KEYCLOAK_REALM", "oauth2-oidc"),
                            env.get("CLIENT_ID", "flows-web"), env.get("REDIRECT_URI", "http://127.0.0.1:8402/callback"))


class LoginError(Exception):
    pass


def create_client(cfg: ClientConfig, transport: httpx.AsyncBaseTransport | None = None, clock=time.time) -> FastAPI:
    app = FastAPI(title="authorization code + PKCE client")
    pending: dict[str, dict] = {}   # transaction id -> state, nonce, verifier, created
    sessions: dict[str, dict] = {}  # session id -> user
    app.state.pending, app.state.sessions = pending, sessions

    def http() -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=transport, timeout=10)

    async def validate_id_token(id_token: str, expected_nonce: str | None) -> dict:
        async with http() as c:
            keys = jwt.PyJWKSet.from_dict((await c.get(cfg.jwks_url)).json())
        try:
            kid = jwt.get_unverified_header(id_token).get("kid")
            key = next((k for k in keys.keys if k.key_id == kid), None)
            if key is None:
                raise LoginError("ID token signed with an unknown key")
            claims = jwt.decode(id_token, key.key, algorithms=["RS256"], audience=cfg.client_id, issuer=cfg.issuer,
                                options={"require": ["iss", "aud", "exp", "iat", "sub"]})
        except jwt.InvalidTokenError as e:
            raise LoginError(f"ID token rejected: {e}") from e
        if cfg.check_nonce and expected_nonce and not hmac.compare_digest(claims.get("nonce", ""), expected_nonce):
            raise LoginError("nonce mismatch: this ID token was not issued for this login")
        return claims

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/login")
    def login():
        tx, state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        params = {"response_type": "code", "client_id": cfg.client_id, "redirect_uri": cfg.redirect_uri,
                  "scope": cfg.scope, "state": state, "nonce": nonce}
        verifier = None
        if cfg.use_pkce:
            verifier = new_verifier()
            params |= {"code_challenge": s256(verifier), "code_challenge_method": "S256"}
        for old in [k for k, v in list(pending.items()) if clock() - v["created"] > TX_TTL_S]:
            pending.pop(old, None)  # logins nobody finished: their number must not grow for ever
        pending[tx] = {"state": state, "nonce": nonce, "verifier": verifier, "created": clock()}
        resp = RedirectResponse(cfg.authorize_url + "?" + urllib.parse.urlencode(params), 302)
        resp.set_cookie("oauth_tx", tx, max_age=TX_TTL_S, httponly=True, samesite="lax")
        return resp

    @app.get("/callback")
    async def callback(request: Request):
        q = request.query_params
        if "error" in q:
            return JSONResponse({"error": q["error"], "detail": q.get("error_description")}, status_code=400)
        tx = pending.pop(request.cookies.get("oauth_tx", ""), None)  # pop: a transaction completes once
        if tx and clock() - tx["created"] > TX_TTL_S:
            tx = None
        if cfg.check_state and (tx is None or not hmac.compare_digest(q.get("state", "").encode(), tx["state"].encode())):
            return JSONResponse({"error": "state mismatch: this callback does not belong to a login we started"},
                                status_code=400)
        form = {"grant_type": "authorization_code", "code": q.get("code", ""), "redirect_uri": cfg.redirect_uri,
                "client_id": cfg.client_id}
        if tx and tx["verifier"]:
            form["code_verifier"] = tx["verifier"]
        auth = (cfg.client_id, cfg.client_secret) if cfg.client_secret else None
        async with http() as c:
            r = await c.post(cfg.token_url, data=form, auth=auth)
        if r.status_code != 200:
            return JSONResponse({"error": "token request failed", "detail": r.json()}, status_code=400)
        tokens = r.json()
        try:
            claims = await validate_id_token(tokens["id_token"], tx["nonce"] if tx else None)
        except (LoginError, KeyError) as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        sid = secrets.token_urlsafe(24)
        sessions[sid] = {"sub": claims["sub"], "name": claims.get("preferred_username", claims["sub"])}
        resp = RedirectResponse("/me", 302)
        resp.set_cookie("sid", sid, httponly=True, samesite="lax")
        resp.delete_cookie("oauth_tx")
        return resp

    @app.get("/me")
    def me(request: Request):
        user = sessions.get(request.cookies.get("sid", ""))
        return user if user else JSONResponse({"error": "not logged in"}, status_code=401)

    return app
