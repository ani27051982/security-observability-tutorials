"""A client credentials token provider: one token shared by every request, renewed before it expires.

Author: Animesh Kumar Dubey

What goes wrong without it, and what each line here prevents:

* asking the identity provider for a token on every call (one extra round trip per request, and
  the IdP becomes a dependency of every hop): the token is cached until shortly before ``exp``;
* refreshing exactly at ``exp`` (a request that leaves with 1 s left arrives with an expired
  token): renew when less than ``max(skew, 10% of the lifetime)`` is left;
* a stampede at start-up or at renewal (100 concurrent requests, 100 token requests): one
  ``asyncio.Lock`` with a second check inside it, so only the first caller fetches;
* failing at the first missed renewal: while the old token is still valid it is served, and the
  identity provider is tried again every ``retry_s`` seconds;
* asking for every scope "just in case": the provider asks for the scopes it is configured with,
  and the identity provider refuses scopes the client was not granted.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import httpx


class TokenError(Exception):
    def __init__(self, status: int, error: str, description: str = ""):
        super().__init__(f"{error}: {description}" if description else error)
        self.status, self.error, self.description = status, error, description


@dataclass
class CachedToken:
    value: str
    expires_at: float
    lifetime: float
    scope: str


class ClientCredentialsProvider:
    def __init__(self, token_url: str, client_id: str, client_secret: str, scope: str | None = None,
                 http: httpx.AsyncClient | None = None, clock=time.monotonic, skew_s: float = 30,
                 retry_s: float = 5):
        self.token_url, self.client_id, self.client_secret, self.scope = token_url, client_id, client_secret, scope
        self.http = http or httpx.AsyncClient(timeout=10)
        self.clock = clock
        self.skew_s, self.retry_s = skew_s, retry_s
        self._retry_at = 0.0
        self._cached: CachedToken | None = None
        self._lock = asyncio.Lock()
        self.fetches = 0

    def _fresh(self) -> bool:
        c = self._cached
        if c is None:
            return False
        margin = max(self.skew_s, 0.1 * c.lifetime)
        return self.clock() < c.expires_at - margin

    async def token(self) -> str:
        if self._fresh():
            return self._cached.value
        async with self._lock:
            if not self._fresh():  # another caller may have fetched while we waited
                old = self._cached
                if old and self.clock() < min(old.expires_at, self._retry_at):
                    return old.value
                try:
                    self._cached = await self._fetch()
                except TokenError:
                    # it may have expired, or been refused by the API, while we waited for the answer
                    if self._cached is None or self.clock() >= self._cached.expires_at:
                        raise
                    self._retry_at = self.clock() + self.retry_s
            return self._cached.value

    def invalidate(self, token: str) -> None:
        """The resource server said this token is invalid (revoked, keys rotated): fetch a new one next time."""
        if self._cached and self._cached.value == token:
            self._cached = None

    @property
    def cached(self) -> CachedToken | None:
        return self._cached

    async def _fetch(self) -> CachedToken:
        self.fetches += 1
        data = {"grant_type": "client_credentials"}
        if self.scope:
            data["scope"] = self.scope
        # client_secret_basic: the secret goes in the Authorization header, not in the form body,
        # so it is not logged with form parameters
        try:
            r = await self.http.post(self.token_url, data=data, auth=(self.client_id, self.client_secret))
        except httpx.HTTPError as e:  # refused, timed out, broken off
            raise TokenError(0, "token_endpoint_unreachable", type(e).__name__) from e
        try:
            body = r.json()
            body = body if isinstance(body, dict) else {}
        except ValueError:  # an error page, whatever its content type says
            body = {}
        if r.status_code != 200:
            raise TokenError(r.status_code, body.get("error", f"http_{r.status_code}"), body.get("error_description", ""))
        if not isinstance(body.get("access_token"), str):
            raise TokenError(r.status_code, "invalid_token_response", "a 200 without an access_token")
        lifetime = float(body.get("expires_in", 60))
        return CachedToken(body["access_token"], self.clock() + lifetime, lifetime, body.get("scope", ""))
