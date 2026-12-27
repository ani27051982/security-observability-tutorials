"""A token endpoint for the two grants of this lesson: refresh_token (rotating) and token exchange.

Author: Animesh Kumar Dubey

    POST /token   grant_type=refresh_token                 (public client: client_id in the form)
                  grant_type=urn:ietf:params:oauth:grant-type:token-exchange  (confidential: HTTP Basic)
    GET  /jwks    the signing key
    GET  /healthz

``Sts.login()`` stands in for the authorization code flow of lessons 02 and 03: it returns the
first access and refresh token of a new login. Access tokens are RS256 JWTs signed with a key made
at start-up; the exchange checks the subject token's signature with that key before believing it.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
import urllib.parse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .exchange import ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE, ExchangeError, ExchangePolicy
from .rotation import InvalidGrant, RefreshTokenStore

ISSUER = "http://sts.test"


class Sts:
    def __init__(self, store: RefreshTokenStore | None = None, policy: ExchangePolicy | None = None,
                 clients: dict[str, str] | None = None, clock=time.time):
        self.clock = clock
        self.store = store or RefreshTokenStore(clock=clock)
        self.policy = policy or ExchangePolicy()
        self.clients = clients if clients is not None else {"orders-api": "orders-secret", "reporting-job": "job-secret"}
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key())), "kid": "sts-1",
                    "alg": "RS256", "use": "sig"}

    def sign(self, claims: dict) -> str:
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "sts-1"})

    def access_token(self, sub: str, client_id: str, scope: str, aud: str | list[str]) -> str:
        now = int(self.clock())
        return self.sign({"iss": ISSUER, "sub": sub, "aud": aud, "azp": client_id, "scope": scope,
                          "iat": now, "exp": now + 300, "jti": secrets.token_hex(8)})

    def login(self, sub: str, client_id: str = "orders-spa", scope: str = "orders.read") -> dict:
        return {"access_token": self.access_token(sub, client_id, scope, "orders-api"),
                "refresh_token": self.store.issue(sub, client_id, scope)}

    def verify(self, token: str) -> dict:
        return jwt.decode(token, self.key.public_key(), algorithms=["RS256"], issuer=ISSUER,
                          options={"verify_aud": False})


def _client_auth(request: Request, clients: dict[str, str]) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        client_id, _, secret = base64.b64decode(value, validate=True).decode().partition(":")
    except ValueError:  # not base64, or not UTF-8
        return None
    expected = clients.get(client_id)
    if expected is None:  # no stand-in secret: whatever it is, somebody can send it
        return None
    return client_id if secrets.compare_digest(expected.encode(), secret.encode()) else None


def create_app(sts: Sts | None = None) -> FastAPI:
    sts = sts or Sts()
    app = FastAPI(title="mini token service")
    app.state.sts = sts

    def error(code: str, description: str, status: int = 400) -> JSONResponse:
        return JSONResponse({"error": code, "error_description": description}, status_code=status)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/jwks")
    def jwks():
        return {"keys": [sts.jwk]}

    @app.post("/token")
    async def token(request: Request):
        form = dict(urllib.parse.parse_qsl((await request.body()).decode()))
        grant = form.get("grant_type")
        if grant == "refresh_token":
            try:
                new_refresh, rec = sts.store.rotate(form.get("refresh_token", ""), form.get("client_id", ""))
            except InvalidGrant as e:
                return error("invalid_grant", str(e))
            return {"access_token": sts.access_token(rec.sub, rec.client_id, rec.scope, "orders-api"),
                    "refresh_token": new_refresh, "token_type": "Bearer", "expires_in": 300}
        if grant == TOKEN_EXCHANGE:
            requester = _client_auth(request, sts.clients)
            if requester is None:
                return error("invalid_client", "client authentication failed", 401)
            if form.get("subject_token_type") != ACCESS_TOKEN_TYPE:
                return error("invalid_request", "subject_token_type must be an access token")
            try:
                subject = sts.verify(form.get("subject_token", ""))
            except jwt.InvalidTokenError as e:
                return error("invalid_request", f"subject token rejected: {e}")  # RFC 8693, section 2.2.2
            try:
                claims = sts.policy.exchange(subject, requester, form.get("audience", ""), form.get("scope"),
                                             int(sts.clock()))
            except ExchangeError as e:
                return error(e.error, str(e))
            return {"access_token": sts.sign(claims), "issued_token_type": ACCESS_TOKEN_TYPE,
                    "token_type": "Bearer", "expires_in": claims["exp"] - claims["iat"]}
        return error("unsupported_grant_type", f"{grant} is not supported here")

    return app


app = create_app()
