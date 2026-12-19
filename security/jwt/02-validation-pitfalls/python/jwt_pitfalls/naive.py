"""A hand-written validator with every classic mistake. It exists to be attacked by the tests.

Author: Animesh Kumar Dubey

Mistakes, each exploited in tests/unit:

1. trusts ``alg`` from the header, including ``none``;
2. uses whatever key bytes the store returns for HS256, so an RSA *public* key works as an HMAC
   secret (algorithm confusion);
3. passes ``kid`` to a store that trusts it (path traversal, SQL injection);
4. checks no claim at all: no ``exp``, ``nbf``, ``iss`` or ``aud``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .tokens import b64d


class Rejected(Exception):
    pass


class NaiveValidator:
    def __init__(self, lookup: Callable[[str], bytes]) -> None:
        self.lookup = lookup

    def validate(self, token: str) -> dict:
        try:
            head, body, sig = token.split(".")
            header = json.loads(b64d(head))
            signing_input, signature = f"{head}.{body}".encode(), b64d(sig)
            alg = header["alg"]
            if alg.lower() != "none":                                  # mistake 1
                key = self.lookup(header.get("kid", "rsa-1"))           # mistake 3
                if alg == "HS256":                                      # mistake 2
                    expected = hmac.new(key, signing_input, hashlib.sha256).digest()
                    if not hmac.compare_digest(expected, signature):
                        raise Rejected("bad HMAC")
                elif alg == "RS256":
                    public = serialization.load_pem_public_key(key)
                    public.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
                else:
                    raise Rejected(f"unsupported alg {alg}")
            return json.loads(b64d(body))                               # mistake 4
        except (ValueError, KeyError, InvalidSignature, OSError, TypeError) as e:
            raise Rejected(str(e) or type(e).__name__) from e
