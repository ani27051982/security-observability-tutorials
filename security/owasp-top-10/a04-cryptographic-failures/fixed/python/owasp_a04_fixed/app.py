"""The same account service with the right primitives (OWASP A04:2025, fixed).

Author: Animesh Kumar Dubey

* passwords: Argon2id (RFC 9106 parameters: 64 MiB, 3 passes, 4 lanes) with a 16-byte random
  salt, stored in PHC format so parameters can be raised later;
* the profile token: AES-256-GCM, a fresh 96-bit nonce per token, ``profile-v1`` as associated
  data; any changed byte fails authentication;
* the key comes from ``OWASP_A04_PROFILE_KEY`` (base64, 32 bytes); without it the app does not start;
* invite codes and reset tokens: ``secrets.token_urlsafe(32)`` (256 bits from the OS CSPRNG),
  stored as SHA-256 digests and compared in constant time.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets

from cryptography.exceptions import InvalidKey, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

AAD = b"profile-v1"
ARGON2 = {"length": 32, "iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}


class MissingKey(RuntimeError):
    """The process refuses to start without a real key."""


def load_key(value: str | None) -> bytes:
    if not value:
        raise MissingKey("OWASP_A04_PROFILE_KEY is not set (base64 of 32 random bytes)")
    try:
        key = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise MissingKey("OWASP_A04_PROFILE_KEY is not base64") from None
    if len(key) != 32:
        raise MissingKey("OWASP_A04_PROFILE_KEY must be 32 bytes")
    return key


def hash_password(password: str) -> str:
    return Argon2id(salt=os.urandom(16), **ARGON2).derive_phc_encoded(password.encode())


def verify_password(password: str, encoded: str) -> bool:
    try:
        Argon2id.verify_phc_encoded(password.encode(), encoded)
        return True
    except InvalidKey:
        return False


def encrypt_profile(key: bytes, email: str, role: str = "user") -> str:
    nonce = os.urandom(12)
    body = json.dumps({"email": email, "uid": 10, "role": role}, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(nonce + AESGCM(key).encrypt(nonce, body, AAD)).decode()


def decrypt_profile(key: bytes, token: str) -> dict:
    raw = base64.urlsafe_b64decode(token)
    return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], AAD))


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Credentials(BaseModel):
    email: str
    password: str


class ResetRequest(BaseModel):
    email: str


class ResetConfirm(BaseModel):
    email: str
    token: str
    new_password: str


async def valid_text(request: Request) -> None:
    """JSON can carry half a surrogate pair ("\\ud800"). UTF-8 cannot, so once stored it would break every later answer."""
    try:
        json.dumps(json.loads(await request.body() or b"null"), ensure_ascii=False).encode()
    except UnicodeEncodeError:
        raise HTTPException(400, "the text is not valid Unicode") from None
    except (ValueError, RecursionError):
        pass  # not JSON: the endpoint's own checks answer that


def create_app(key: bytes | None = None, victim_password: str | None = None) -> FastAPI:
    key = key if key is not None else load_key(os.environ.get("OWASP_A04_PROFILE_KEY"))
    users = {"victim@shop.example": {"hash": hash_password(victim_password or secrets.token_hex(16)), "role": "user"}}
    resets: dict[str, str] = {}
    app = FastAPI(title="A04 fixed", dependencies=[Depends(valid_text)])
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
        account = {"hash": hash_password(c.password), "role": "user"}
        if users.setdefault(c.email, account) is not account:  # someone registered it while we hashed
            raise HTTPException(409, "exists")
        return {"email": c.email}

    @app.post("/login")
    def login(c: Credentials) -> dict:
        user = users.get(c.email)
        if not user or not verify_password(c.password, user["hash"]):
            raise HTTPException(401, "bad credentials")
        return {"profile": encrypt_profile(key, c.email, user["role"])}

    @app.get("/me")
    def me(x_profile: str = Header()) -> dict:
        try:
            profile = decrypt_profile(key, x_profile)
        except (InvalidTag, ValueError, binascii.Error):
            raise HTTPException(401, "invalid profile token") from None
        return {"email": profile["email"], "role": profile["role"]}

    @app.post("/invites")
    def invite() -> dict:
        return {"code": secrets.token_urlsafe(32)}

    @app.post("/password-reset")
    def reset(r: ResetRequest) -> dict:
        if r.email in users:
            token = secrets.token_urlsafe(32)
            resets[r.email] = digest(token)  # only the digest is stored
            outbox.append({"to": r.email, "token": token})  # the e-mail to the owner
        return {"sent": True}

    @app.post("/password-reset/confirm")
    def confirm(r: ResetConfirm) -> dict:
        stored = resets.get(r.email)
        if stored is None or not hmac.compare_digest(stored, digest(r.token)):
            raise HTTPException(400, "invalid token")
        if resets.pop(r.email, None) != stored:  # one request takes the token, a second one finds it gone
            raise HTTPException(400, "invalid token")
        users[r.email]["hash"] = hash_password(r.new_password)
        return {"reset": r.email}

    return app
