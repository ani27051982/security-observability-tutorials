"""HTTP: login and an orders API, unlimited under /vulnerable, limited under /fixed.

Author: Animesh Kumar Dubey

Fixed limits (defaults, all configurable):

* ``POST /fixed/login``: per client IP or IPv6 /64 network (5 burst, 1 every 12 s) **and** per username
  (5 burst, 1 every 3 min): spraying one password over many accounts hits the IP bucket,
  stuffing many passwords from many IPs into one account hits the username bucket;
* ``GET /fixed/orders``: per user (10 burst, 5/s); one noisy user cannot starve the others.

A refused request is ``429`` with ``Retry-After`` and the ``RateLimit`` / ``RateLimit-Policy``
headers in the form of IETF draft 07. ``LIMITER=redis`` (with ``REDIS_URL``) shares the buckets between replicas.
"""

from __future__ import annotations

import hmac
import os
from typing import Callable

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .bucket import Decision, Limiter, TokenBucket
from .client_ip import leftmost_xff, limit_key, trusted_client_ip

USERS = {"alice": "dev-only-not-a-secret", "bob": "dev-only-not-a-secret-either"}
TOKENS = {"lab-token-alice": "alice", "lab-token-bob": "bob"}


class Login(BaseModel):
    username: str
    password: str


def too_many(decision: Decision, policy: str) -> JSONResponse:
    return JSONResponse({"detail": "too many requests"}, status_code=429, headers={
        "Retry-After": str(decision.retry_after), "RateLimit-Policy": policy,
        "RateLimit": f"limit={decision.limit}, remaining=0, reset={decision.retry_after}"})


def create_app(make_limiter: Callable[[int, float], Limiter], trusted_proxies: tuple[str, ...] = ("127.0.0.1/32",),
               login_ip: tuple[int, float] = (5, 1 / 12), login_user: tuple[int, float] = (5, 1 / 180),
               orders: tuple[int, float] = (10, 5.0)) -> FastAPI:
    app = FastAPI(title="Rate limiting and abuse")
    naive_ip_bucket = make_limiter(*login_ip)
    ip_bucket, user_bucket, order_bucket = make_limiter(*login_ip), make_limiter(*login_user), make_limiter(*orders)
    app.state.stats = {"vulnerable_login_attempts": 0, "fixed_login_attempts": 0}

    def check_password(req: Login) -> bool:
        expected = USERS.get(req.username)  # bytes: compare_digest refuses non-ASCII text
        same = hmac.compare_digest((expected or "").encode(), req.password.encode("utf-8", "surrogatepass"))
        return same and expected is not None

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/vulnerable/login")
    def v_login(req: Login, request: Request):
        ip = leftmost_xff(request.client.host, request.headers.get("x-forwarded-for"))
        decision = naive_ip_bucket.take(f"ip:{ip}")
        if not decision.allowed:
            return too_many(decision, "5;w=60")
        app.state.stats["vulnerable_login_attempts"] += 1
        if not check_password(req):
            raise HTTPException(401, "bad credentials")
        return {"token": f"lab-token-{req.username}"}

    @app.post("/fixed/login")
    def f_login(req: Login, request: Request):
        xff = ",".join(request.headers.getlist("x-forwarded-for"))  # several header lines are one list
        ip = limit_key(trusted_client_ip(request.client.host, xff, trusted_proxies))
        for bucket, key, policy in ((ip_bucket, f"ip:{ip}", "5;w=60"), (user_bucket, f"user:{req.username.lower()}", "5;w=900")):
            decision = bucket.take(key)
            if not decision.allowed:
                return too_many(decision, policy)
        app.state.stats["fixed_login_attempts"] += 1
        if not check_password(req):
            raise HTTPException(401, "bad credentials")
        return {"token": f"lab-token-{req.username}"}

    def user_of(authorization: str) -> str:
        user = TOKENS.get(authorization.removeprefix("Bearer "))
        if user is None:
            raise HTTPException(401, "unauthenticated")
        return user

    @app.get("/vulnerable/orders")
    def v_orders(authorization: str = Header(default="")) -> dict:
        return {"user": user_of(authorization), "orders": []}

    @app.get("/fixed/orders")
    def f_orders(authorization: str = Header(default="")):
        user = user_of(authorization)
        decision = order_bucket.take(f"user:{user}")
        if not decision.allowed:
            return too_many(decision, "10;w=2")
        return JSONResponse({"user": user, "orders": []},
                            headers={"RateLimit": f"limit={decision.limit}, remaining={decision.remaining}, reset=0"})

    return app


def _from_env() -> FastAPI:
    if os.environ.get("LIMITER") == "redis":
        import redis

        from .bucket import RedisTokenBucket

        client = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0"))
        make = lambda cap, rate: RedisTokenBucket(client, cap, rate)  # noqa: E731
    else:
        make = lambda cap, rate: TokenBucket(cap, rate)  # noqa: E731
    proxies = tuple(p for p in os.environ.get("TRUSTED_PROXIES", "127.0.0.1/32").split(",") if p)
    return create_app(make, trusted_proxies=proxies)


app = _from_env()
