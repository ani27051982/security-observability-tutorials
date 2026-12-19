"""HTTP: publish the encryption key, issue nested tokens, consume them naively or strictly.

Author: Animesh Kumar Dubey

``TRUSTED_ISSUER_JWK`` (a public ES256 JWK as JSON) makes the app trust another issuer, which is
how the integration tests mint tokens with their own key and send them to both apps.
"""

from __future__ import annotations

import json
import os
import time

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from .nested import AUDIENCE, ISSUER, Issuer, NaiveConsumer, Recipient, Rejected, StrictConsumer, issue_nested


class TokenRequest(BaseModel):
    sub: str
    email: str = "alice@example.test"


def create_app(issuer: Issuer | None = None, recipient: Recipient | None = None,
               trusted_issuer_jwk: dict | None = None) -> FastAPI:
    issuer, recipient = issuer or Issuer(), recipient or Recipient()
    naive = NaiveConsumer(recipient)
    strict = StrictConsumer(recipient, trusted_issuer_jwk or issuer.public_jwk())
    app = FastAPI(title="JWE: nested signed and encrypted tokens")

    def run(consumer, authorization: str) -> dict:
        try:
            claims = consumer.consume(authorization.removeprefix("Bearer "))
        except Rejected as e:
            raise HTTPException(401, f"rejected: {e}") from e
        return {"sub": claims.get("sub"), "role": claims.get("role", "user"), "email": claims.get("email")}

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/.well-known/jwks.json")
    def jwks() -> dict:
        return {"keys": [recipient.public_jwk()]}

    @app.post("/token")
    def token(req: TokenRequest) -> dict:
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": req.sub, "email": req.email, "iat": now, "exp": now + 300}
        return {"access_token": issue_nested(issuer, recipient.key, claims)}

    @app.get("/naive/me")
    def naive_me(authorization: str = Header(default="")) -> dict:
        return run(naive, authorization)

    @app.get("/strict/me")
    def strict_me(authorization: str = Header(default="")) -> dict:
        return run(strict, authorization)

    return app


def _from_env() -> FastAPI:
    raw = os.environ.get("TRUSTED_ISSUER_JWK")
    return create_app(trusted_issuer_jwk=json.loads(raw) if raw else None)


app = _from_env()
