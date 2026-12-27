"""The values the tests try to leak: generated per run, test card numbers only, example.com addresses.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import base64
import json
import secrets
from urllib.parse import quote


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def make_corpus() -> dict[str, str]:
    """Fresh secret values for one test run. The card numbers are the networks' public test numbers."""
    jwt = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': 'u-42', 'nonce': secrets.token_hex(8)})}.{secrets.token_urlsafe(32)}"
    return {
        "email": f"jane.doe.{secrets.token_hex(3)}@example.com",
        "password": f"pw-{secrets.token_urlsafe(12)}",
        "card": "4111 1111 1111 1111",
        "card_plain": "5555555555554444",
        "jwt": jwt,
        "api_token": secrets.token_urlsafe(24),
        "db_password": secrets.token_hex(10),
    }


def leaked(output: str, corpus: dict[str, str]) -> dict[str, int]:
    """How many times each secret value appears in ``output``: as it is, without spaces (cards), percent-encoded (URLs)."""
    found = {}
    for name, value in corpus.items():
        forms = {value, value.replace(" ", ""), quote(value, safe="")}
        count = sum(output.count(f) for f in forms)
        if count:
            found[name] = count
    return found
