"""The orders API with three layers: token, scope (coarse, in code), policy (fine-grained, in OPA).

Author: Animesh Kumar Dubey

    GET  /orders/{id}          scope orders.read, then OPA action "read"
    POST /orders/{id}/refund   scope orders.refund, then OPA action "refund"
    GET  /healthz

Every decision answer includes the policy's reasons, so a 403 says *which* rule said no.

Environment for ``uvicorn oauth_authz.api:app``: ``AUTHZ_ISSUER``, ``AUTHZ_AUDIENCE`` (orders-api),
``OPA_URL`` (http://127.0.0.1:8181).
"""

from __future__ import annotations

import os

import jwt
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from .opa import OpaClient
from .subject import TokenVerifier, subject_from_claims

ORDERS = {
    1: {"id": 1, "owner": "alice", "region": "eu", "amount": 40},
    2: {"id": 2, "owner": "alice", "region": "eu", "amount": 250},
    3: {"id": 3, "owner": "erin", "region": "us", "amount": 30},
    4: {"id": 4, "owner": "bob", "region": "eu", "amount": 20},
}


def create_app(verifier, opa: OpaClient) -> FastAPI:
    app = FastAPI(title="orders API with OPA")
    app.state.refunds = []

    async def authorize(request: Request, order_id: int, action: str, scope: str):
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None, JSONResponse({"error": "unauthorized"}, 401, headers={"WWW-Authenticate": "Bearer"})
        try:
            claims = await run_in_threadpool(verifier.verify, token)  # may fetch the JWKS: not on the event loop
        except (jwt.PyJWTError, ValueError) as e:  # ValueError: the JWKS endpoint answered with an error page
            return None, JSONResponse({"error": "invalid_token", "detail": str(e)}, 401,
                                      headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
        subject = subject_from_claims(claims)
        if scope not in subject.scopes:  # coarse: did the user let this app do this at all?
            return None, JSONResponse({"error": "insufficient_scope", "scope": scope}, 403,
                                      headers={"WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{scope}"'})
        order = ORDERS.get(order_id)
        if order is None:
            return None, JSONResponse({"error": "not found"}, 404)
        resource = {k: order[k] for k in ("owner", "region", "amount")}
        decision = await opa.decide(subject.as_input(), action, resource)
        if not decision.allow:
            return None, JSONResponse({"error": "forbidden", "reasons": decision.reasons, "source": decision.source},
                                      503 if decision.source == "fail-closed" else 403)
        return (subject, order, decision), None

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/orders/{order_id}")
    async def read(order_id: int, request: Request):
        ok, err = await authorize(request, order_id, "read", "orders.read")
        if err:
            return err
        _, order, decision = ok
        return {"order": order, "reasons": decision.reasons}

    @app.post("/orders/{order_id}/refund")
    async def refund(order_id: int, request: Request):
        ok, err = await authorize(request, order_id, "refund", "orders.refund")
        if err:
            return err
        subject, order, decision = ok
        app.state.refunds.append({"order": order_id, "by": subject.sub})
        return {"refunded": order["amount"], "by": subject.sub, "reasons": decision.reasons}

    return app


def from_env(env=os.environ) -> FastAPI:
    issuer = env.get("AUTHZ_ISSUER", "http://127.0.0.1:8080/realms/oauth2-oidc")
    verifier = TokenVerifier(issuer, env.get("AUTHZ_AUDIENCE", "orders-api"), issuer + "/protocol/openid-connect/certs")
    return create_app(verifier, OpaClient(env.get("OPA_URL", "http://127.0.0.1:8181")))


app = from_env()
