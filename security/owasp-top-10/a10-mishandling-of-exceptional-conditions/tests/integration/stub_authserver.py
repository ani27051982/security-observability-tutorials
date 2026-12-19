"""A token introspection service for the A10 integration tests (RFC 7662 shape): good-token is active.

Author: Animesh Kumar Dubey
"""

import asyncio
from urllib.parse import parse_qs

from fastapi import FastAPI, Request

app = FastAPI(title="introspection stub")


async def token_of(request: Request) -> str:
    return parse_qs((await request.body()).decode()).get("token", [""])[0]  # form body, no multipart package


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/introspect")
async def introspect(request: Request) -> dict:
    return {"active": await token_of(request) == "good-token"}


@app.post("/slow")
async def slow(request: Request) -> dict:
    await asyncio.sleep(3)  # longer than the vulnerable client's 2 s timeout
    return {"active": await token_of(request) == "good-token"}
