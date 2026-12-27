"""Sign, then encrypt: a JWS (ES256) carried as the plaintext of a JWE (RSA-OAEP-256 + A256GCM).

Author: Animesh Kumar Dubey

Order and roles (RFC 7519 section 11.2): the **issuer signs** with its private signing key, then
**encrypts to the recipient's public encryption key**. The recipient decrypts with its private key
and then verifies the inner signature with the issuer's public key. The outer header says
``"cty": "JWT"`` so the recipient knows a JWT is inside.

Two consumers:

* ``NaiveConsumer`` decrypts and trusts what it finds. But the encryption key is *public*: anyone
  can encrypt ``{"sub": "attacker", "role": "admin"}`` to it. Encryption gives confidentiality,
  not authenticity;
* ``StrictConsumer`` pins the key-management and content algorithms (no ``RSA1_5``, no ``dir``),
  requires ``cty: JWT``, requires a signed JWT inside, verifies it against the trusted issuer's key,
  and checks ``exp``, ``iss`` and ``aud``.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Callable

from joserfc import jwe, jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, OctKey, RSAKey

KEY_ALG, CONTENT_ENC = "RSA-OAEP-256", "A256GCM"
ISSUER, AUDIENCE = "https://issuer.lab.test", "payments-api"


class Rejected(Exception):
    pass


@dataclass
class Issuer:
    key: ECKey = field(default_factory=lambda: ECKey.generate_key("P-256", parameters={"kid": "sig-1"}))

    def public_jwk(self) -> dict:
        return {**self.key.as_dict(private=False), "alg": "ES256", "use": "sig"}

    def sign(self, claims: dict) -> str:
        return jws.serialize_compact({"alg": "ES256", "typ": "JWT", "kid": self.key.kid},
                                     json.dumps(claims, separators=(",", ":")), self.key, algorithms=["ES256"])


@dataclass
class Recipient:
    key: RSAKey = field(default_factory=lambda: RSAKey.generate_key(2048, parameters={"kid": "enc-1"}))

    def public_jwk(self) -> dict:
        return {**self.key.as_dict(private=False), "alg": KEY_ALG, "use": "enc"}


def encrypt(plaintext: str, recipient_public: RSAKey | dict, alg: str = KEY_ALG, enc: str = CONTENT_ENC,
            cty: str | None = "JWT") -> str:
    key = recipient_public if isinstance(recipient_public, (RSAKey, ECKey, OctKey)) else RSAKey.import_key(recipient_public)
    header = {"alg": alg, "enc": enc, "kid": key.kid} if key.kid else {"alg": alg, "enc": enc}
    if cty:
        header["cty"] = cty
    return jwe.encrypt_compact(header, plaintext, key, algorithms=[alg, enc])


def issue_nested(issuer: Issuer, recipient_public: RSAKey | dict, claims: dict) -> str:
    return encrypt(issuer.sign(claims), recipient_public)


class NaiveConsumer:
    """Decrypts and believes. Accepts unsigned JWEs and never checks an inner signature."""

    def __init__(self, recipient: Recipient) -> None:
        self.recipient = recipient

    def consume(self, token: str) -> dict:
        try:
            plain = jwe.decrypt_compact(token, self.recipient.key,
                                        algorithms=[KEY_ALG, "RSA1_5", CONTENT_ENC, "A128GCM", "A128CBC-HS256"]).plaintext
            text = plain.decode()
            if text.count(".") == 2:  # a JWS inside: read its payload without verifying it
                return json.loads(jws.extract_compact(text.encode()).payload)
            return json.loads(text)
        except (JoseError, ValueError) as e:
            raise Rejected(f"{type(e).__name__}") from e


class StrictConsumer:
    def __init__(self, recipient: Recipient, trusted_issuer_jwk: dict, issuer: str = ISSUER, audience: str = AUDIENCE,
                 clock: Callable[[], float] = time.time, leeway: int = 30) -> None:
        self.recipient = recipient
        self.issuer_key = ECKey.import_key(trusted_issuer_jwk)
        self.issuer, self.audience, self.clock, self.leeway = issuer, audience, clock, leeway

    def consume(self, token: str) -> dict:
        if token.count(".") != 4:
            raise Rejected("not a compact JWE (5 segments)")
        try:
            outer = jwe.decrypt_compact(token, self.recipient.key, algorithms=[KEY_ALG, CONTENT_ENC])
        except (JoseError, ValueError) as e:  # ValueError: a segment that is not base64url
            raise Rejected(f"decryption failed: {type(e).__name__}") from e
        if outer.headers().get("cty", "").upper() != "JWT":
            raise Rejected("the JWE does not carry a signed JWT (cty must be JWT)")
        inner = outer.plaintext
        if inner.count(b".") != 2:
            raise Rejected("the JWE does not carry a signed JWT")
        try:
            signed = jws.deserialize_compact(inner, self.issuer_key, algorithms=["ES256"])
        except (JoseError, ValueError) as e:
            raise Rejected(f"inner signature invalid: {type(e).__name__}") from e
        if signed.headers().get("kid") != self.issuer_key.kid:
            raise Rejected("inner JWS signed by an unknown key")
        claims = json.loads(signed.payload)
        self._check_claims(claims)
        return claims

    def _check_claims(self, claims: dict) -> None:
        now = self.clock()
        for name in ("exp", "iat", "iss", "aud", "sub"):
            if name not in claims:
                raise Rejected(f"missing {name}")
        if claims["iss"] != self.issuer:
            raise Rejected("wrong issuer")
        aud = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        if self.audience not in aud:
            raise Rejected("wrong audience")
        if claims["exp"] + self.leeway <= now:
            raise Rejected("expired")


def self_encrypted(claims: dict, key: OctKey) -> str:
    """``dir`` + A256GCM: a server encrypting for itself (an encrypted cookie). One shared key, no RSA."""
    return jwe.encrypt_compact({"alg": "dir", "enc": "A256GCM"}, json.dumps(claims), key, algorithms=["dir", "A256GCM"])


def open_self_encrypted(token: str, key: OctKey) -> dict:
    return json.loads(jwe.decrypt_compact(token, key, algorithms=["dir", "A256GCM"]).plaintext)


def sizes(claims: dict) -> dict[str, int]:
    """Characters on the wire for the same claims, signed only vs signed then encrypted."""
    issuer, recipient = Issuer(), Recipient()
    signed = issuer.sign(claims)
    ec_recipient = ECKey.generate_key("P-256", parameters={"kid": "enc-ec"})
    return {
        "JWS ES256": len(signed),
        "JWE RSA-OAEP-256 + A256GCM (nested JWS)": len(encrypt(signed, recipient.key)),
        "JWE ECDH-ES+A256KW + A256GCM (nested JWS)": len(encrypt(signed, ec_recipient, alg="ECDH-ES+A256KW")),
        "JWE dir + A256GCM (claims only, self-issued)": len(self_encrypted(claims, OctKey.generate_key(256))),
    }
