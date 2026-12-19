"""An account service whose cryptography is all present and all wrong (OWASP A04:2025, vulnerable).

Author: Animesh Kumar Dubey

* passwords: ``md5(password)``, no salt, so equal passwords have equal hashes and a leak cracks at GPU speed;
* the profile token: AES-128 in **ECB** mode over ``email=...&uid=10&role=user``; equal blocks
  encrypt to equal blocks, so ciphertext blocks can be cut and pasted into a new valid token;
* the AES key is a constant in this file (and in the Java jar): anyone with the code can mint tokens;
* invite codes and password-reset tokens come from ``random.Random`` (Mersenne Twister): 624 outputs
  reveal its whole state, and every later token can be computed.

Runs only inside tests, on 127.0.0.1.
"""

from __future__ import annotations

import base64
import hashlib
import os
import random

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

SECRET_KEY = b"dev-only-key-16b"  # BUG: a key in the source code is a published key


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # BUG: fast, unsalted


def encrypt_profile(email: str, role: str = "user", key: bytes = SECRET_KEY) -> str:
    padder = padding.PKCS7(128).padder()
    data = padder.update(f"email={email}&uid=10&role={role}".encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # BUG: ECB  # nosemgrep
    return base64.urlsafe_b64encode(enc.update(data) + enc.finalize()).decode()


def decrypt_profile(token: str, key: bytes = SECRET_KEY) -> dict[str, str]:
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()  # nosemgrep
    raw = dec.update(base64.urlsafe_b64decode(token)) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    text = (unpadder.update(raw) + unpadder.finalize()).decode()
    return dict(part.split("=", 1) for part in text.split("&"))


def new_token(rng: random.Random) -> str:
    return "".join(f"{rng.getrandbits(32):08x}" for _ in range(4))  # BUG: not a CSPRNG


class Credentials(BaseModel):
    email: str
    password: str


class ResetRequest(BaseModel):
    email: str


class ResetConfirm(BaseModel):
    email: str
    token: str
    new_password: str


def create_app(victim_password: str | None = None, seed: int | None = None) -> FastAPI:
    rng = random.Random(seed)
    users = {"victim@shop.example": {"hash": hash_password(victim_password or os.urandom(16).hex()), "role": "user"}}
    resets: dict[str, str] = {}
    app = FastAPI(title="A04 vulnerable")
    outbox: list[dict] = []
    app.state.users = users
    app.state.outbox = outbox

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/register", status_code=201)
    def register(c: Credentials) -> dict:
        if c.email in users:
            raise HTTPException(409, "exists")
        users[c.email] = {"hash": hash_password(c.password), "role": "user"}
        return {"email": c.email}

    @app.post("/login")
    def login(c: Credentials) -> dict:
        user = users.get(c.email)
        if not user or user["hash"] != hash_password(c.password):
            raise HTTPException(401, "bad credentials")
        return {"profile": encrypt_profile(c.email, user["role"])}

    @app.get("/me")
    def me(x_profile: str = Header()) -> dict:
        try:
            profile = decrypt_profile(x_profile)
            return {"email": profile["email"], "role": profile["role"]}
        except Exception:  # noqa: BLE001 - any broken token is a 401
            raise HTTPException(401, "invalid profile token") from None

    @app.post("/invites")
    def invite() -> dict:
        return {"code": new_token(rng)}

    @app.post("/password-reset")
    def reset(r: ResetRequest) -> dict:
        if r.email in users:
            resets[r.email] = new_token(rng)
            outbox.append({"to": r.email, "token": resets[r.email]})  # the e-mail to the owner
        return {"sent": True}

    @app.post("/password-reset/confirm")
    def confirm(r: ResetConfirm) -> dict:
        if resets.get(r.email) != r.token:
            raise HTTPException(400, "invalid token")
        del resets[r.email]
        users[r.email]["hash"] = hash_password(r.new_password)
        return {"reset": r.email}

    return app


app = create_app()
