"""PKCE (RFC 7636) by hand: the code verifier, the S256 challenge, and the server-side check.

Author: Animesh Kumar Dubey

The client makes a random ``code_verifier`` (43 to 128 characters from ``[A-Za-z0-9-._~]``),
sends ``BASE64URL(SHA256(verifier))`` as ``code_challenge`` in the authorization request, and the
verifier itself in the token request. Whoever steals the code from the redirect does not have the
verifier, which never left the client. ``plain`` sends the verifier as the challenge, so anyone who
sees the authorization request sees it too; OAuth 2.1 requires S256.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

_VERIFIER = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def new_verifier(n_bytes: int = 32) -> str:
    """32 random bytes give 43 characters and 256 bits of entropy (RFC 7636 section 7.1)."""
    v = b64url(secrets.token_bytes(n_bytes))
    if not _VERIFIER.match(v):
        raise ValueError("verifier must be 43 to 128 characters: use 32 to 96 random bytes")
    return v


def s256(verifier: str) -> str:
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def is_valid_verifier(verifier: str) -> bool:
    return bool(_VERIFIER.match(verifier or ""))


def verify(verifier: str | None, challenge: str | None, method: str | None) -> bool:
    """The authorization server's check at the token endpoint. Only S256 is accepted."""
    if not challenge or not verifier or method != "S256" or not is_valid_verifier(verifier):
        return False
    return hmac.compare_digest(s256(verifier), challenge)
