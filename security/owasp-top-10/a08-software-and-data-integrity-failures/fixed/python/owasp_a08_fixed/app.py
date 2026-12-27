"""The same shop service, verifying integrity before it trusts data from outside.

Author: Animesh Kumar Dubey

1. Preferences are JSON with an HMAC-SHA256 tag (``<payload>.<tag>``, both base64url). JSON can
   only produce dicts, lists, strings and numbers, and the tag proves the server wrote it. A
   pickle, an edited payload or a cookie over 4 KB is a 400; nothing is deserialised first.
2. The payment webhook carries ``X-Signature: t=<unix time>,v1=<hex HMAC-SHA256(secret, "t.body")>``
   (the scheme payment providers such as Stripe use). The tag is checked over the **raw** body
   bytes with ``hmac.compare_digest``, the timestamp must be within 300 s, and an event id is
   processed once, so a captured request cannot be replayed. The ids are kept for 31 days, because
   a provider signs each retry with a new timestamp and may send one weeks later.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Callable

from fastapi import Cookie, FastAPI, Header, HTTPException, Request, Response

TOLERANCE_SECONDS = 300
REMEMBER_SECONDS = 31 * 86_400  # longer than the provider can resend an event (Stripe: 30 days, by hand)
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
    seen_events: dict[str, float] = {}  # event id -> when it was applied, oldest first
    app.state.orders, app.state.seen_events = orders, seen_events

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/prefs")
    async def save_prefs(request: Request, response: Response) -> dict:
        try:
            prefs = await request.json()
        except ValueError:
            raise HTTPException(422, "preferences must be JSON") from None
        if not isinstance(prefs, dict):
            raise HTTPException(422, "preferences must be an object")
        cookie = sign_prefs(key, prefs)
        if len(cookie) > MAX_COOKIE:  # read_prefs would refuse it on every later request
            raise HTTPException(422, "preferences are too large")
        response.set_cookie("prefs", cookie, httponly=True, samesite="lax")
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
            timestamp, given = fields["t"], fields["v1"].encode()
            if not re.fullmatch(r"[0-9]{1,12}", timestamp):
                raise ValueError(timestamp)
        except (KeyError, ValueError):
            raise HTTPException(401, "missing or malformed signature") from None
        timestamp = int(timestamp)
        if abs(clock() - timestamp) > TOLERANCE_SECONDS:
            raise HTTPException(401, "timestamp outside tolerance")
        expected = webhook_signature(secret, timestamp, body).split("v1=")[1]
        if not hmac.compare_digest(given, expected.encode()):  # bytes: a str may only hold ASCII here
            raise HTTPException(401, "bad signature")

    @app.post("/webhooks/payment")
    async def payment_webhook(request: Request, x_signature: str | None = Header(None)) -> dict:
        body = await request.body()  # the exact bytes that were signed, before any parsing
        verify(x_signature, body)
        try:
            event = json.loads(body)
        except ValueError:
            event = None
        if (not isinstance(event, dict) or not isinstance(event.get("id"), str) or type(event.get("order_id")) is not int
                or not isinstance(event.get("status"), str)):
            raise HTTPException(422, "event needs id, order_id and status")
        while seen_events and next(iter(seen_events.values())) < clock() - REMEMBER_SECONDS:
            del seen_events[next(iter(seen_events))]
        if event["id"] in seen_events:
            return {"received": event["id"], "duplicate": True}
        order = orders.get(event["order_id"])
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
