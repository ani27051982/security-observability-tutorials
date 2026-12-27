"""Issuer and resource server in one small FastAPI app.

Author: Animesh Kumar Dubey

* ``GET /.well-known/jwks.json`` publishes next, active and retiring public keys with
  ``Cache-Control: max-age`` equal to the TTL the overlap window assumes;
* ``POST /token`` signs with the active key;
* ``GET /me`` verifies a bearer token through ``JwksVerifier``: against this app's own ring, or
  against another issuer when ``JWKS_URL`` is set (that is how the Java and Python apps verify
  each other's tokens in the integration tests);
* ``POST /admin/rotate`` and ``POST /admin/purge`` exist only when ``LAB_ADMIN=1`` (tests).

Run: ``uvicorn jwt_anatomy.api:app`` (binds wherever you tell uvicorn; tests use 127.0.0.1).
"""

from __future__ import annotations

import os

import jwt
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .keyring import KeyRing, RotationTooEarly
from .verifier import JwksVerifier, KeysUnavailable, http_fetch


class TokenRequest(BaseModel):
    sub: str


class PurgeRequest(BaseModel):
    force: bool = False


def create_app(ring: KeyRing, jwks_url: str | None = None, issuer: str | None = None,
               admin: bool = False, cache_ttl: float | None = None) -> FastAPI:
    app = FastAPI(title="JWT anatomy and JWKS rotation")
    fetch = http_fetch(jwks_url) if jwks_url else ring.jwks
    verifier = JwksVerifier(fetch, issuer=issuer or ring.issuer, audience=ring.audience, clock=ring.clock,
                            cache_ttl=ring.jwks_cache_ttl if cache_ttl is None else cache_ttl,
                            min_refetch_interval=0 if cache_ttl == 0 else 30)
    app.state.ring, app.state.verifier = ring, verifier

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/.well-known/jwks.json")
    def jwks() -> JSONResponse:
        return JSONResponse(ring.jwks(), headers={"Cache-Control": f"public, max-age={ring.jwks_cache_ttl}"})

    @app.post("/token")
    def token(req: TokenRequest) -> dict:
        return {"access_token": ring.sign(req.sub), "token_type": "Bearer", "expires_in": ring.token_ttl,
                "kid": ring.active.kid}

    @app.get("/me")
    def me(authorization: str = Header(default="")) -> dict:
        if not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token")
        try:
            claims = verifier.verify(authorization.removeprefix("Bearer "))
        except jwt.InvalidTokenError as e:
            raise HTTPException(401, f"invalid token: {type(e).__name__}") from e
        except KeysUnavailable as e:  # a 401 would log every user out because the issuer is down
            raise HTTPException(503, str(e), headers={"Retry-After": "30"}) from e
        return {"sub": claims["sub"], "iss": claims["iss"], "kid": jwt.get_unverified_header(
            authorization.removeprefix("Bearer "))["kid"]}

    if admin:
        @app.post("/admin/rotate")
        def rotate() -> dict:
            try:
                ring.rotate()
            except RotationTooEarly as e:
                raise HTTPException(409, str(e)) from e
            return ring.states()

        @app.post("/admin/purge")
        def purge(req: PurgeRequest) -> dict:
            return {"removed": ring.purge(force=req.force), **ring.states()}

    return app


def _from_env() -> FastAPI:
    ring = KeyRing(alg=os.environ.get("JWT_ALG", "ES256"), issuer=os.environ.get("JWT_ISSUER",
                   "https://issuer.lab.test"), jwks_cache_ttl=int(os.environ.get("JWKS_CACHE_TTL", "300")))
    cache = os.environ.get("VERIFIER_CACHE_TTL")
    return create_app(ring, jwks_url=os.environ.get("JWKS_URL") or None, issuer=os.environ.get("TRUSTED_ISSUER"),
                      admin=os.environ.get("LAB_ADMIN") == "1", cache_ttl=float(cache) if cache else None)


app = _from_env()
