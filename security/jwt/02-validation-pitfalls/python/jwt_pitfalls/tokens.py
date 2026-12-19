"""Small helpers shared by the validators and the attack builders.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import base64
import json


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def segment(obj: dict) -> str:
    return b64e(json.dumps(obj, separators=(",", ":")).encode())
