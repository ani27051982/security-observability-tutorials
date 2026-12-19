"""The same shop service, verifying integrity before it trusts data from outside.

Author: Animesh Kumar Dubey

1. Preferences are JSON with an HMAC-SHA256 tag (``<payload>.<tag>``, both base64url). JSON can
   only produce dicts, lists, strings and numbers, and the tag proves the server wrote it. A
   pickle, an edited payload or a cookie over 4 KB is a 400; nothing is deserialised first.
2. The payment webhook carries ``X-Signature: t=<unix time>,v1=<hex HMAC-SHA256(secret, "t.body")>``
   (the scheme payment providers such as Stripe use). The tag is checked over the **raw** body
   bytes with ``hmac.compare_digest``, the timestamp must be within 300 s, and an event id is
   processed once, so a captured request cannot be replayed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Callable

from fastapi import Cookie, FastAPI, Header, HTTPException, Request, Response

TOLERANCE_SECONDS = 300
MAX_COOKIE = 4096


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_prefs(key: bytes, prefs: dict) -> str:
    payload = json.dumps(prefs, separators=(",", ":"), sort_keys=True).encode()
    return f"{b64(payload)}.{b64(hmac.new(key, payload, hashlib.sha256).digest())}"


def load_prefs(key: bytes, cookie: str) -> dict:
    if len(cookie) > MAX_COOKIE or cookie.count(".") != 1:
        raise ValueError("malformed")
    payload_b64, tag_b64 = cookie.split(".")
    payload = unb64(payload_b64)
    if not hmac.compare_digest(unb64(tag_b64), hmac.new(key, payload, hashlib.sha256).digest()):
        raise ValueError("bad signature")  # checked before a single byte is parsed
    prefs = json.loads(payload)
    if not isinstance(prefs, dict):
        raise ValueError("not an object")
    return prefs


def webhook_signature(secret: bytes, timestamp: int, body: bytes) -> str:
    tag = hmac.new(secret, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={tag}"


def create_app(prefs_key: bytes | None = None, webhook_secret: bytes | None = None,
               clock: Callable[[], float] = time.time) -> FastAPI:
    app = FastAPI(title="A08 shop (fixed)")
    key = prefs_key or secrets.token_bytes(32)
    secret = webhook_secret or secrets.token_bytes(32)
    orders = {1: {"id": 1, "total": 4999, "status": "unpaid"}, 2: {"id": 2, "total": 120, "status": "unpaid"}}
    seen_events: dict[str, float] = {}
    app.state.orders = orders

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/prefs")
    async def save_prefs(request: Request, response: Response) -> dict:
        prefs = await request.json()
        if not isinstance(prefs, dict):
            raise HTTPException(422, "preferences must be an object")
        response.set_cookie("prefs", sign_prefs(key, prefs), httponly=True, samesite="lax")
        return prefs

    @app.get("/prefs")
    def read_prefs(prefs: str | None = Cookie(None)) -> dict:
        if not prefs:
            return {}
        try:
            return load_prefs(key, prefs)
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as e:
            raise HTTPException(400, f"preferences rejected: {e}") from None

    def verify(header: str | None, body: bytes) -> None:
        try:
            fields = dict(part.split("=", 1) for part in (header or "").split(","))
            timestamp, given = int(fields["t"]), fields["v1"]
        except (KeyError, ValueError):
            raise HTTPException(401, "missing or malformed signature") from None
        if abs(clock() - timestamp) > TOLERANCE_SECONDS:
            raise HTTPException(401, "timestamp outside tolerance")
        expected = webhook_signature(secret, timestamp, body).split("v1=")[1]
        if not hmac.compare_digest(given, expected):
            raise HTTPException(401, "bad signature")

    @app.post("/webhooks/payment")
    async def payment_webhook(request: Request, x_signature: str | None = Header(None)) -> dict:
        body = await request.body()  # the exact bytes that were signed, before any parsing
        verify(x_signature, body)
        event = json.loads(body)
        if not isinstance(event, dict) or not {"id", "order_id", "status"} <= event.keys():
            raise HTTPException(422, "event needs id, order_id and status")
        for event_id, at in list(seen_events.items()):
            if at < clock() - 2 * TOLERANCE_SECONDS:
                del seen_events[event_id]  # older than any timestamp we would still accept
        if event["id"] in seen_events:
            return {"received": event["id"], "duplicate": True}
        order = orders.get(event.get("order_id"))
        if order is None:
            raise HTTPException(404, "unknown order")
        seen_events[event["id"]] = clock()
        order["status"] = event["status"]
        return {"received": event["id"], "duplicate": False}

    @app.get("/orders/{order_id}")
    def get_order(order_id: int) -> dict:
        if order_id not in orders:
            raise HTTPException(404, "unknown order")
        return orders[order_id]

    return app


# The shared secret comes from the environment (the provider's dashboard shows it once); random otherwise.
app = create_app(webhook_secret=os.environ.get("A08_WEBHOOK_SECRET", "").encode() or None)
