"""The web app that signs users in with OIDC: login, callback, /me, logout. Sessions live server-side.

Author: Animesh Kumar Dubey

    GET /login        state, nonce and PKCE verifier kept server-side; redirect to the provider
    GET /callback     state check, code exchange, ID token validation, userinfo (same sub), session
    GET /me           the claims of the signed-in user (no tokens)
    GET /logout       drop the local session, then RP-initiated logout at the provider
    GET /logged-out   where the provider sends the browser back to

The browser only ever holds an opaque session id (``sid`` cookie, HttpOnly, SameSite=Lax). Tokens
stay in the server's session store; ``/me`` returns claims, never a token.

Configuration (environment, for ``uvicorn oidc_login.app:app``): ``OIDC_ISSUER``, ``OIDC_CLIENT_ID``,
``OIDC_CLIENT_SECRET``, ``OIDC_REDIRECT_URI``, ``OIDC_POST_LOGOUT_REDIRECT_URI``.
"""

from __future__ import annotations

import os
import secrets

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from .rp import IdTokenError, RelyingParty, RpConfig

SESSION_COOKIE = "sid"
LOGIN_TTL_S = 600  # as long as the state cookie lives


def config_from_env(env=os.environ) -> RpConfig:
    return RpConfig(
        issuer=env.get("OIDC_ISSUER", "http://127.0.0.1:8080/realms/oauth2-oidc"),
        client_id=env.get("OIDC_CLIENT_ID", "oidc-web"),
        client_secret=env.get("OIDC_CLIENT_SECRET", "dev-only-not-a-secret-oidc-web"),
        redirect_uri=env.get("OIDC_REDIRECT_URI", "http://127.0.0.1:8403/callback"),
        post_logout_redirect_uri=env.get("OIDC_POST_LOGOUT_REDIRECT_URI", "http://127.0.0.1/logged-out"),
    )


def create_app(cfg: RpConfig, transport: httpx.AsyncBaseTransport | None = None, clock=None) -> FastAPI:
    rp = RelyingParty(cfg, transport, **({"clock": clock} if clock else {}))
    app = FastAPI(title="OIDC login")
    app.state.rp = rp
    app.state.pending: dict[str, dict] = {}
    app.state.sessions: dict[str, dict] = {}

    def drop_unfinished_logins() -> None:
        for state in [k for k, v in list(app.state.pending.items()) if rp.clock() - v["created"] >= LOGIN_TTL_S]:
            app.state.pending.pop(state, None)

    def session_of(request: Request) -> dict | None:
        return app.state.sessions.get(request.cookies.get(SESSION_COOKIE, ""))

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/login")
    async def login():
        state, nonce, verifier = secrets.token_urlsafe(16), secrets.token_urlsafe(16), secrets.token_urlsafe(48)
        drop_unfinished_logins()
        app.state.pending[state] = {"nonce": nonce, "verifier": verifier, "created": rp.clock()}
        resp = RedirectResponse(await rp.authorization_url(state, nonce, verifier), 302)
        resp.set_cookie("oidc_state", state, max_age=LOGIN_TTL_S, httponly=True, samesite="lax")
        return resp

    @app.get("/callback")
    async def callback(request: Request):
        q = request.query_params
        state = request.cookies.get("oidc_state", "")
        drop_unfinished_logins()
        tx = app.state.pending.pop(state, None)
        if not state or tx is None or q.get("state") != state:
            return JSONResponse({"error": "state mismatch"}, status_code=400)
        if "error" in q:
            return JSONResponse({"error": q["error"]}, status_code=400)
        try:
            tokens = await rp.exchange(q.get("code", ""), tx["verifier"])
            claims = await rp.validate_id_token(tokens["id_token"], tx["nonce"], tokens["access_token"])
            info = await rp.userinfo(tokens["access_token"], claims["sub"])
        except IdTokenError as e:
            return JSONResponse({"error": f"login refused: {e}"}, status_code=401)
        except Exception as e:  # the token endpoint said no (authlib raises OAuthError)
            return JSONResponse({"error": f"token request failed: {e}"}, status_code=400)
        sid = secrets.token_urlsafe(32)
        app.state.sessions[sid] = {"claims": claims, "userinfo": info, "id_token": tokens["id_token"],
                                   "access_token": tokens["access_token"], "refresh_token": tokens.get("refresh_token")}
        resp = RedirectResponse("/me", 302)
        resp.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="lax")
        resp.delete_cookie("oidc_state")
        return resp

    @app.get("/me")
    def me(request: Request):
        s = session_of(request)
        if s is None:
            return JSONResponse({"error": "not logged in"}, status_code=401)
        c, u = s["claims"], s["userinfo"]
        return {"sub": c["sub"], "username": u.get("preferred_username"), "email": u.get("email"),
                "name": u.get("name"), "auth_time": c.get("auth_time"), "acr": c.get("acr")}

    @app.get("/logout")
    async def logout(request: Request):
        s = app.state.sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)
        if s is None:
            resp = RedirectResponse("/logged-out", 302)
        else:
            resp = RedirectResponse(await rp.end_session_url(s["id_token"], secrets.token_urlsafe(8)), 302)
        resp.delete_cookie(SESSION_COOKIE)
        return resp

    @app.get("/logged-out")
    def logged_out():
        return {"status": "logged out"}

    return app


app = create_app(config_from_env())
