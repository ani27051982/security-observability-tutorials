"""Take a compact JWS apart and put it back together by hand.

Author: Animesh Kumar Dubey

A JWT in compact form is three base64url segments: ``header.payload.signature``. The signature
covers the ASCII bytes ``header.payload`` (the *signing input*), not the decoded JSON, which is why
re-serialising the claims (other key order, other spacing) breaks the signature.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def compact_json(obj: dict) -> bytes:
    """JSON the way most libraries emit it: no spaces, so the token stays small."""
    return json.dumps(obj, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Parts:
    header: dict
    payload: dict
    signature: bytes
    signing_input: bytes


def split(token: str) -> Parts:
    """Decode the three segments WITHOUT verifying anything (for inspection only)."""
    segments = token.split(".")
    if len(segments) != 3:
        raise ValueError(f"a compact JWS has 3 segments, this has {len(segments)}")
    head, body, sig = segments
    return Parts(json.loads(b64url_decode(head)), json.loads(b64url_decode(body)), b64url_decode(sig),
                 f"{head}.{body}".encode("ascii"))


def hs256_by_hand(header: dict, payload: dict, secret: bytes) -> str:
    """HS256 in five lines: HMAC-SHA256 over ``b64(header) + '.' + b64(payload)``."""
    signing_input = f"{b64url_encode(compact_json(header))}.{b64url_encode(compact_json(payload))}"
    signature = hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(signature)}"
