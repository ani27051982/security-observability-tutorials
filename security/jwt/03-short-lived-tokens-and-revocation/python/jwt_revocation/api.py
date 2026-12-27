"""HTTP: login, refresh with rotation, logout (deny-list), logout everywhere (version bump), /me.

Author: Animesh Kumar Dubey

``STORE=redis`` with ``REDIS_URL`` shares the deny-list and versions between replicas;
``STORE=memory`` keeps them per process. ``SIGNING_KEY_FILE`` lets several replicas share one
ES256 key (the tests write a fresh one); without it each process generates its own.
"""

from __future__ import annotations

import os
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from .refresh import InvalidRefresh, RefreshTokens
from .service import TokenService
from .stores import MemoryDenyList, MemoryVersions, RedisDenyList, RedisVersions


class Login(BaseModel):
    sub: str


class Refresh(BaseModel):
    refresh_token: str


def create_app(service: TokenService, refresh: RefreshTokens, name: str = "api") -> FastAPI:
    app = FastAPI(title="Short-lived tokens and revocation")
    app.state.service, app.state.refresh = service, refresh

    def bearer(value: str) -> str:
        if not value.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token")
        return value.removeprefix("Bearer ")

    def checked(value: str) -> dict:
        try:
            return service.verify(bearer(value))
        except jwt.InvalidTokenError as e:
            raise HTTPException(401, f"{type(e).__name__}: {e}") from e

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "instance": name}

    @app.post("/login")
    def login(req: Login) -> dict:
        return {"access_token": service.issue(req.sub), "refresh_token": refresh.issue(req.sub),
                "expires_in": service.access_ttl}

    @app.post("/refresh")
    def do_refresh(req: Refresh) -> dict:
        try:
            sub, new_refresh = refresh.rotate(req.refresh_token)
            access = service.issue(sub)
            refresh.check(new_refresh)  # logged out everywhere meanwhile? Then ``access`` has the new version already
        except InvalidRefresh as e:
            raise HTTPException(401, str(e)) from e
        return {"access_token": access, "refresh_token": new_refresh}

    @app.get("/me")
    def me(authorization: str = Header(default="")) -> dict:
        claims = checked(authorization)
        return {"sub": claims["sub"], "jti": claims["jti"], "ver": claims["ver"], "instance": name}

    @app.post("/logout")
    def logout(req: Refresh | None = None, authorization: str = Header(default="")) -> dict:
        # Without its refresh token in the body, whoever holds a copy can still mint new access tokens.
        # It goes first: the access token has often expired by the time a user logs out.
        ended = bool(req and refresh.revoke(req.refresh_token))
        claims = checked(authorization)
        service.revoke(bearer(authorization))
        return {"revoked_jti": claims["jti"], "refresh_revoked": ended}

    @app.post("/logout-all")
    def logout_all(authorization: str = Header(default="")) -> dict:
        claims = checked(authorization)
        families = refresh.revoke_user(claims["sub"])  # first: a refresh that sees the new version must fail
        return {"version": service.revoke_all(claims["sub"]), "refresh_families": families}

    return app


def _key():
    path = os.environ.get("SIGNING_KEY_FILE")
    if path:
        priv = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key()


def _from_env() -> FastAPI:
    priv, pub = _key()
    if os.environ.get("STORE") == "redis":
        import redis

        client = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0"))
        deny, versions = RedisDenyList(client), RedisVersions(client)
    else:
        deny, versions = MemoryDenyList(), MemoryVersions()
    service = TokenService(priv, pub, deny, versions, access_ttl=int(os.environ.get("ACCESS_TTL", "300")))
    return create_app(service, RefreshTokens(versions=versions), name=os.environ.get("INSTANCE", "api"))


app = _from_env()
