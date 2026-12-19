"""Encrypt a record under its own data key (DEK), wrap the DEK with the KEK, and re-wrap on rotation.

Author: Animesh Kumar Dubey

Layout of one stored record::

    {"v": 1, "kek": 3, "dek": <DEK wrapped by KEK v3>, "nonce": <12 bytes>, "ct": <AES-256-GCM(data)>}

The record id is the associated data (AAD) of both layers, so a ciphertext copied onto another
record fails to decrypt. Rotating the KEK changes only ``kek`` and ``dek`` (about 60 bytes); the
data ciphertext, however large, is not read or rewritten.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, replace

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .kek import Kek

FORMAT = 1


@dataclass(frozen=True)
class Envelope:
    kek_version: int
    wrapped_dek: bytes
    nonce: bytes
    ciphertext: bytes

    def to_json(self) -> str:
        b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
        return json.dumps({"v": FORMAT, "kek": self.kek_version, "dek": b64(self.wrapped_dek),
                           "nonce": b64(self.nonce), "ct": b64(self.ciphertext)}, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Envelope":
        d = json.loads(text)
        if d.get("v") != FORMAT:
            raise ValueError(f"unknown envelope format {d.get('v')!r}")
        unb64 = base64.b64decode
        return cls(int(d["kek"]), unb64(d["dek"]), unb64(d["nonce"]), unb64(d["ct"]))


def encrypt(kek: Kek, plaintext: bytes, context: bytes) -> Envelope:
    dek = AESGCM.generate_key(bit_length=256)  # one per record: no nonce reuse, small blast radius
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, context)
    version, wrapped = kek.wrap(dek, context)
    return Envelope(version, wrapped, nonce, ciphertext)


def decrypt(kek: Kek, env: Envelope, context: bytes) -> bytes:
    dek = kek.unwrap(env.kek_version, env.wrapped_dek, context)
    return AESGCM(dek).decrypt(env.nonce, env.ciphertext, context)


def rewrap(kek: Kek, env: Envelope, context: bytes) -> Envelope:
    """Unwrap the DEK with whatever KEK version wrapped it and wrap it with the primary. Data untouched."""
    if env.kek_version == kek.primary():
        return env
    dek = kek.unwrap(env.kek_version, env.wrapped_dek, context)
    version, wrapped = kek.wrap(dek, context)
    return replace(env, kek_version=version, wrapped_dek=wrapped)
