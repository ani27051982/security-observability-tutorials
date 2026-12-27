"""The reporting job: calls the orders API (lesson 04) with a client credentials token.

Author: Animesh Kumar Dubey

``OrdersClient`` adds the token, and on a 401 ``invalid_token`` drops the cached token and retries
once (the API may have rotated keys or the token may have been revoked). A 403 is not retried:
a new token would carry the same scopes.

    GET /report     how many orders, and how many token requests it took so far
    GET /healthz

Environment for ``uvicorn oauth_client_credentials.service:app``: ``TOKEN_URL``, ``CLIENT_ID``
(reporting-job), ``CLIENT_SECRET``, ``SCOPE`` (empty: the client's default scopes),
``ORDERS_URL`` (http://127.0.0.1:8404).
"""

from __future__ import annotations

import os

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from .tokens import ClientCredentialsProvider, TokenError


class ApiError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"{status}: {detail}")
        self.status, self.detail = status, detail


class OrdersClient:
    def __init__(self, base_url: str, provider: ClientCredentialsProvider, http: httpx.AsyncClient):
        self.base_url, self.provider, self.http = base_url.rstrip("/"), provider, http
        self.retries = 0

    async def _call(self, method: str, path: str, **kw) -> dict:
        token = await self.provider.token()
        r = await self.http.request(method, self.base_url + path, headers={"Authorization": f"Bearer {token}"}, **kw)
        if r.status_code == 401 and "invalid_token" in r.headers.get("www-authenticate", ""):
            self.provider.invalidate(token)
            self.retries += 1
            token = await self.provider.token()
            r = await self.http.request(method, self.base_url + path, headers={"Authorization": f"Bearer {token}"}, **kw)
        if r.status_code >= 400:
            raise ApiError(r.status_code, r.headers.get("www-authenticate", r.text))
        try:
            return r.json()
        except ValueError as e:  # a proxy's error page
            raise ApiError(r.status_code, "no JSON answer") from e

    async def orders(self) -> list[dict]:
        return (await self._call("GET", "/orders"))["orders"]

    async def create(self, item: str) -> dict:
        return await self._call("POST", "/orders", json={"item": item})


def create_app(provider: ClientCredentialsProvider, orders_url: str, http: httpx.AsyncClient | None = None) -> FastAPI:
    app = FastAPI(title="reporting job")
    client = OrdersClient(orders_url, provider, http or httpx.AsyncClient(timeout=10))
    app.state.client = client

    @app.exception_handler(TokenError)
    def no_token(_, e: TokenError):
        return JSONResponse({"error": "no token", "detail": str(e)}, status_code=502)

    @app.exception_handler(ApiError)
    def refused(_, e: ApiError):
        return JSONResponse({"error": "orders API refused", "status": e.status, "detail": e.detail}, status_code=502)

    @app.exception_handler(httpx.HTTPError)
    def unreachable(_, e: httpx.HTTPError):
        return JSONResponse({"error": "orders API unreachable", "detail": type(e).__name__}, status_code=502)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/report")
    async def report():
        orders = await client.orders()
        return {"orders": len(orders), "token_requests": provider.fetches, "retries": client.retries,
                "scope": provider.cached.scope if provider.cached else None}

    @app.post("/report/annotate")
    async def annotate():
        """Tries a write the job has no scope for: shows least privilege from the caller's side."""
        return await client.create("report-marker")

    return app


def from_env(env=os.environ) -> FastAPI:
    provider = ClientCredentialsProvider(
        env.get("TOKEN_URL", "http://127.0.0.1:8080/realms/oauth2-oidc/protocol/openid-connect/token"),
        env.get("CLIENT_ID", "reporting-job"), env.get("CLIENT_SECRET", "dev-only-not-a-secret-reporting-job"),
        env.get("SCOPE") or None)
    return create_app(provider, env.get("ORDERS_URL", "http://127.0.0.1:8404"))


app = from_env()
