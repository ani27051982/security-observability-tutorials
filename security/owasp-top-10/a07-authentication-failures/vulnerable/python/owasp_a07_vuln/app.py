"""A login service with the five authentication failures that keep showing up in breach reports.

Author: Animesh Kumar Dubey

Deliberately vulnerable: binds to 127.0.0.1 and only runs inside the tests. Passwords are stored
properly (scrypt), because storage is A04's lesson; everything around the hash is wrong:

1. unlimited login attempts and different errors for "no such user" and "wrong password", so a
   leaked combo list can be replayed (credential stuffing) and usernames enumerated;
2. an unknown username returns before any hashing: about 0.1 ms instead of a full scrypt, a
   timing oracle for valid usernames even if the messages were identical;
3. the session id a browser already has is kept at login (session fixation): an attacker who
   planted it is now logged in as the victim;
4. ``/register`` accepts ``123456``;
5. a TOTP step exists but ``/me`` never checks it, and the code is compared with ``==``.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass
from typing import Callable

from fastapi import Cookie, FastAPI, HTTPException, Response
from pydantic import BaseModel

SCRYPT = {"n": 2**14, "r": 8, "p": 5}  # OWASP's 2^14/8/5 option, same cost as 2^17/8/1, 16 MiB
COOKIE = "sid"


def hash_password(password: str, salt: bytes, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT["n"], r=SCRYPT["r"], p=p, maxmem=64 * 2**20)


def totp(secret: bytes, at: float, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 time-based one-time password (HMAC-SHA1, dynamic truncation)."""
    mac = hmac.new(secret, int(at // step).to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF) % 10**digits
    return f"{code:0{digits}d}"


@dataclass
class User:
    username: str
    salt: bytes
    pw_hash: bytes
    totp_secret: bytes


class Credentials(BaseModel):
    username: str
    password: str


class MfaIn(BaseModel):
    code: str


def create_app(users: dict[str, str] | None = None, clock: Callable[[], float] = time.time,
               scrypt_p: int = SCRYPT["p"]) -> FastAPI:
    app = FastAPI(title="A07 login (vulnerable)")
    accounts: dict[str, User] = {}
    sessions: dict[str, dict] = {}
    app.state.accounts, app.state.sessions = accounts, sessions

    def add_user(username: str, password: str) -> User:
        salt = os.urandom(16)
        accounts[username] = User(username, salt, hash_password(password, salt, scrypt_p), os.urandom(20))
        return accounts[username]

    for name, pw in (users or {}).items():
        add_user(name, pw)

    def session(sid: str | None, response: Response) -> tuple[str, dict]:
        if sid in sessions:
            return sid, sessions[sid]
        sid = secrets.token_urlsafe(16)
        sessions[sid] = {"user": None, "mfa": False}
        response.set_cookie(COOKIE, sid)  # no HttpOnly, no Secure, no SameSite
        return sid, sessions[sid]

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/login")
    def login_page(response: Response, sid: str | None = Cookie(None)) -> dict:
        session(sid, response)  # every visitor gets a session before logging in
        return {"form": "username, password"}

    @app.post("/register", status_code=201)
    def register(body: Credentials) -> dict:
        if body.username in accounts:
            raise HTTPException(409, "username taken")
        add_user(body.username, body.password)  # "123456" is fine
        return {"username": body.username}

    @app.post("/login")
    def login(body: Credentials, response: Response, sid: str | None = Cookie(None)) -> dict:
        user = accounts.get(body.username)
        if user is None:
            raise HTTPException(404, "no such user")  # enumeration, and no hash was computed
        if not hmac.compare_digest(hash_password(body.password, user.salt, scrypt_p), user.pw_hash):
            raise HTTPException(401, "wrong password")  # no counter, no delay, no lockout
        _, s = session(sid, response)  # keeps the session id the browser came with
        s["user"] = body.username
        return {"user": body.username, "mfa_required": True}

    @app.post("/mfa")
    def mfa(body: MfaIn, sid: str | None = Cookie(None)) -> dict:
        s = sessions.get(sid or "")
        if not s or not s["user"]:
            raise HTTPException(401, "log in first")
        if body.code == totp(accounts[s["user"]].totp_secret, clock()):  # == on a secret, unlimited tries
            s["mfa"] = True
            return {"mfa": True}
        raise HTTPException(401, "wrong code")

    @app.get("/me")
    def me(sid: str | None = Cookie(None)) -> dict:
        s = sessions.get(sid or "")
        if not s or not s["user"]:
            raise HTTPException(401, "not logged in")
        return {"user": s["user"], "mfa": s["mfa"]}  # mfa is reported, never required

    return app


app = create_app(users={"alice": "correct-horse-battery-staple", "bob": "Password1"})
