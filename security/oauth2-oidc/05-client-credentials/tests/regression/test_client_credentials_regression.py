"""Regression: an hour of calls every 10 s, and when the provider renewed its token, against a golden file.

Author: Animesh Kumar Dubey
"""

import asyncio

import httpx

from oauth_client_credentials.tokens import ClientCredentialsProvider
from testkit import golden


def timeline(lifetime: int) -> dict:
    now = [0.0]
    issued_at = []

    async def handle(request):
        issued_at.append(now[0])
        return httpx.Response(200, json={"access_token": f"t{len(issued_at)}", "expires_in": lifetime})

    p = ClientCredentialsProvider("http://idp/token", "job", "s", http=httpx.AsyncClient(
        transport=httpx.MockTransport(handle)), clock=lambda: now[0])

    async def hour():
        for t in range(0, 3600, 10):
            now[0] = float(t)
            await p.token()

    asyncio.run(hour())
    return {"calls": 360, "token_requests": len(issued_at), "renewed_at_s": issued_at[:6]}


def test_renewal_timeline_matches_golden():
    golden(__file__, "renewals.json", {f"lifetime {s} s": timeline(s) for s in (60, 300, 3600)})
