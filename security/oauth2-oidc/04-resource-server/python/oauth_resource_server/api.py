"""The orders API as an OAuth resource server: bearer tokens in, RFC 6750 error headers out.

Author: Animesh Kumar Dubey

    GET  /orders     scope orders.read
    POST /orders     scope orders.write
    GET  /healthz

401 answers carry ``WWW-Authenticate: Bearer error="invalid_token"`` (no ``error`` at all when
no token was sent, RFC 6750 section 3.1); 403 answers carry ``error="insufficient_scope"`` and
the scope that would have worked. Tokens are only read from the Authorization header: never from
a query string, where they end up in access logs and browser history.

Environment for ``uvicorn oauth_resource_server.api:app``: ``RS_ISSUER``, ``RS_AUDIENCE``
(default orders-api), ``RS_JWKS_URL`` (default: Keycloak's certs endpoint under the issuer).
"""

from __future__ import annotations

import os
import re

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from .validator import InsufficientScope, InvalidToken, Settings, TokenValidator, require_scope


class MissingToken(Exception):
    pass


def settings_from_env(env=os.environ) -> Settings:
    issuer = env.get("RS_ISSUER", "http://127.0.0.1:8080/realms/oauth2-oidc")
    return Settings(issuer=issuer, audience=env.get("RS_AUDIENCE", "orders-api"),
                    jwks_url=env.get("RS_JWKS_URL", issuer + "/protocol/openid-connect/certs"))


def _challenge(status: int, error: str | None, description: str, scope: str | None = None) -> JSONResponse:
    # The description may quote the token (its alg, for one), and RFC 6750 allows no quote, backslash or
    # control character here: what we cannot send becomes ', and nobody can end the header early.
    quotable = re.sub(r"[^\x20-\x21\x23-\x5b\x5d-\x7e]", "'", description)
    parts = ['Bearer realm="orders"']
    if error:
        parts.append(f'error="{error}"')
        parts.append(f'error_description="{quotable}"')
    if scope:
        parts.append(f'scope="{scope}"')
    return JSONResponse({"error": error or "unauthorized", "detail": description}, status_code=status,
                        headers={"WWW-Authenticate": ", ".join(parts)})


def create_app(validator: TokenValidator) -> FastAPI:
    app = FastAPI(title="orders API (resource server)")
    orders: list[dict] = [{"id": 1, "item": "keyboard", "owner": "alice"}]

    @app.exception_handler(InvalidToken)
    async def invalid(_: Request, e: InvalidToken):
        return _challenge(401, "invalid_token", str(e))

    @app.exception_handler(InsufficientScope)
    async def forbidden(_: Request, e: InsufficientScope):
        return _challenge(403, "insufficient_scope", str(e), e.needed)

    def claims(request: Request) -> dict:
        auth = request.headers.get("authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise MissingToken()
        return validator.validate(token.strip())

    @app.exception_handler(MissingToken)
    async def no_token(_: Request, __: Exception):
        return _challenge(401, None, "bearer token required")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/orders")
    def list_orders(c: dict = Depends(claims)):
        require_scope(c, "orders.read")
        return {"orders": orders, "caller": c.get("azp"), "sub": c["sub"]}

    @app.post("/orders", status_code=201)
    async def create_order(request: Request, c: dict = Depends(claims)):
        require_scope(c, "orders.write")
        order = {"id": len(orders) + 1, "item": (await request.json()).get("item", "?"), "owner": c["sub"]}
        orders.append(order)
        return order

    return app


app = create_app(TokenValidator(settings_from_env()))
