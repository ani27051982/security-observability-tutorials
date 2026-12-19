"""A minimal authorization server whose checks can be switched off, to show what each one stops.

Author: Animesh Kumar Dubey

Not a product: it exists so the attacks in ``attacks.py`` run offline and in microseconds. The
user is whoever the ``X-User`` header says (it stands for the login page). Settings:

* ``require_pkce``: refuse authorization requests without an S256 ``code_challenge``.
* ``redirect_match``: ``"exact"`` (OAuth 2.1, RFC 9700) or ``"prefix"`` (the bug: a registered
  ``https://app.example/cb`` also accepts ``https://app.example/cb.evil.example/x``).

Whatever the settings, the token endpoint always does what RFC 9700 section 2.1.1 asks: a code
issued with a challenge needs the verifier, and a verifier for a code issued without a challenge
is refused (the PKCE downgrade). Codes are single use, expire after 60 seconds, and are bound to
the client and the exact redirect_uri of the authorization request. The token response carries
an ID token signed with a key made at start-up (``/jwks``), with the ``nonce`` of the request.
"""

from __future__ import annotations

import json
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from .pkce import verify

CODE_TTL_S = 60


@dataclass
class Settings:
    require_pkce: bool = True
    redirect_match: str = "exact"  # or "prefix"
    clients: dict[str, list[str]] = field(default_factory=lambda: {
        "web": ["http://127.0.0.1/callback"],
        "mobile": ["com.example.app:/callback"],
    })


@dataclass
class Grant:
    client_id: str
    redirect_uri: str
    user: str
    scope: str
    challenge: str | None
    method: str | None
    nonce: str | None
    expires: float


def redirect_allowed(registered: list[str], uri: str, match: str) -> bool:
    if match == "prefix":
        return any(uri.startswith(r) for r in registered)
    return uri in registered  # exact string comparison, nothing else


def _with_params(uri: str, params: dict) -> str:
    sep = "&" if "?" in uri else "?"
    return uri + sep + urllib.parse.urlencode(params)


def create_app(settings: Settings | None = None, clock=time.time) -> FastAPI:
    s = settings or Settings()
    app = FastAPI(title="mini authorization server")
    app.state.settings = s
    app.state.codes: dict[str, Grant] = {}
    app.state.tokens: dict[str, dict] = {}
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())), "kid": "mini-1", "alg": "RS256", "use": "sig"}

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/jwks")
    def jwks():
        return {"keys": [jwk]}

    @app.get("/authorize")
    def authorize(request: Request):
        q = request.query_params
        client_id, redirect_uri = q.get("client_id", ""), q.get("redirect_uri", "")
        registered = s.clients.get(client_id)
        # An unknown client or redirect_uri is shown to the user, never redirected (RFC 6749 4.1.2.1):
        # redirecting would send the error, and the user, to the attacker's URL.
        if registered is None or not redirect_allowed(registered, redirect_uri, s.redirect_match):
            return PlainTextResponse("invalid redirect_uri", status_code=400)
        err = None
        if q.get("response_type") != "code":
            err = "unsupported_response_type"
        elif s.require_pkce and (not q.get("code_challenge") or q.get("code_challenge_method") != "S256"):
            err = "invalid_request"
        if err:
            return RedirectResponse(_with_params(redirect_uri, {"error": err, "state": q.get("state", "")}), 302)
        code = secrets.token_urlsafe(24)
        app.state.codes[code] = Grant(client_id, redirect_uri, request.headers.get("x-user", "alice"),
                                      q.get("scope", ""), q.get("code_challenge"), q.get("code_challenge_method"),
                                      q.get("nonce"), clock() + CODE_TTL_S)
        params = {"code": code, "iss": str(request.base_url).rstrip("/")}
        if "state" in q:
            params["state"] = q["state"]
        return RedirectResponse(_with_params(redirect_uri, params), 302)

    @app.post("/token")
    async def token(request: Request):
        form = dict(urllib.parse.parse_qsl((await request.body()).decode()))

        def bad(desc: str, error: str = "invalid_grant"):
            return JSONResponse({"error": error, "error_description": desc}, status_code=400)

        if form.get("grant_type") != "authorization_code":
            return bad("only authorization_code here", "unsupported_grant_type")
        grant = app.state.codes.pop(form.get("code", ""), None)  # pop: a code works once
        if grant is None:
            return bad("unknown or used code")
        if clock() > grant.expires:
            return bad("code expired")
        if form.get("client_id") != grant.client_id:
            return bad("code was issued to another client")
        if form.get("redirect_uri") != grant.redirect_uri:
            return bad("redirect_uri differs from the authorization request")
        verifier = form.get("code_verifier")
        if grant.challenge is None and verifier is not None:
            return bad("code_verifier sent for a code issued without a challenge (PKCE downgrade)")
        if grant.challenge is not None and not verify(verifier, grant.challenge, grant.method):
            return bad("PKCE verification failed")
        access = secrets.token_urlsafe(24)
        app.state.tokens[access] = {"sub": grant.user, "client_id": grant.client_id, "scope": grant.scope}
        issuer = str(request.base_url).rstrip("/")
        now = int(clock())
        id_claims = {"iss": issuer, "aud": grant.client_id, "sub": grant.user, "iat": now, "exp": now + 300}
        if grant.nonce:
            id_claims["nonce"] = grant.nonce
        id_token = jwt.encode(id_claims, key, algorithm="RS256", headers={"kid": "mini-1"})
        return {"access_token": access, "token_type": "Bearer", "expires_in": 300, "scope": grant.scope,
                "id_token": id_token}

    @app.get("/userinfo")
    def userinfo(request: Request):
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        info = app.state.tokens.get(token)
        if info is None:
            return JSONResponse({"error": "invalid_token"}, status_code=401)
        return {"sub": info["sub"]}

    return app
