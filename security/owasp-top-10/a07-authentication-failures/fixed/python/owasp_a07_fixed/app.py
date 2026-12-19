"""The same login service with the authentication controls that stop each failure.

Author: Animesh Kumar Dubey

1. One generic error for every failed login; a per-username lockout (5 failures, 15 minutes)
   and a per-client throttle (20 failures in 10 minutes) answer 429 with ``Retry-After``. Both
   count the *submitted* username, so they work the same for accounts that do not exist.
2. Unknown usernames are hashed against a dummy hash, so both paths cost one scrypt.
3. Login issues a new session id and deletes the old one; the cookie is ``__Host-sid``
   (HttpOnly, Secure, SameSite=Lax, no Domain), so a subdomain cannot plant it.
4. ``/register`` needs 12..128 characters, not on the common-password list, not the username.
5. After the password the session is ``mfa_pending``: ``/me`` answers 401 until a TOTP code is
   verified. Codes are compared with ``hmac.compare_digest``, a used time step cannot be reused,
   and 5 wrong codes end the session.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from importlib import resources
from typing import Callable

from fastapi import Cookie, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel

SCRYPT = {"n": 2**14, "r": 8, "p": 5}
COOKIE = "__Host-sid"
MAX_FAILURES_PER_USER, LOCKOUT_SECONDS = 5, 15 * 60
MAX_FAILURES_PER_CLIENT, CLIENT_WINDOW_SECONDS = 20, 10 * 60
MAX_MFA_ATTEMPTS = 5
IDLE_TIMEOUT_SECONDS = 15 * 60
MIN_PASSWORD, MAX_PASSWORD = 12, 128
COMMON = frozenset(resources.files(__package__).joinpath("common_passwords.txt").read_text().split())
GENERIC = "invalid username or password"


def hash_password(password: str, salt: bytes, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT["n"], r=SCRYPT["r"], p=p, maxmem=64 * 2**20)


def totp(secret: bytes, at: float, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 time-based one-time password (HMAC-SHA1, dynamic truncation)."""
    mac = hmac.new(secret, int(at // step).to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF) % 10**digits
    return f"{code:0{digits}d}"


def password_problem(username: str, password: str) -> str | None:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        return f"password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters"
    if password in COMMON or password.lower() in COMMON:
        return "password is on a list of common passwords"
    if username.lower() in password.lower():
        return "password must not contain the username"
    return None


@dataclass
class User:
    username: str
    salt: bytes
    pw_hash: bytes
    totp_secret: bytes
    last_totp_step: int = -1


class Credentials(BaseModel):
    username: str
    password: str


class MfaIn(BaseModel):
    code: str


def create_app(users: dict[str, str] | None = None, clock: Callable[[], float] = time.time,
               scrypt_p: int = SCRYPT["p"]) -> FastAPI:
    app = FastAPI(title="A07 login (fixed)")
    accounts: dict[str, User] = {}
    sessions: dict[str, dict] = {}
    user_failures: dict[str, deque] = defaultdict(deque)
    client_failures: dict[str, deque] = defaultdict(deque)
    app.state.accounts, app.state.sessions = accounts, sessions
    dummy_salt = os.urandom(16)
    dummy_hash = hash_password(secrets.token_urlsafe(16), dummy_salt, scrypt_p)

    def add_user(username: str, password: str) -> None:
        salt = os.urandom(16)
        accounts[username] = User(username, salt, hash_password(password, salt, scrypt_p), os.urandom(20))

    for name, pw in (users or {}).items():
        add_user(name, pw)

    def recent(events: deque, window: float) -> int:
        while events and events[0] <= clock() - window:
            events.popleft()
        return len(events)

    def throttled(username: str, client: str) -> int | None:
        """Seconds to wait, or None. Counted per submitted username and per client address."""
        if recent(user_failures[username], LOCKOUT_SECONDS) >= MAX_FAILURES_PER_USER:
            return max(1, math.ceil(user_failures[username][0] + LOCKOUT_SECONDS - clock()))
        if recent(client_failures[client], CLIENT_WINDOW_SECONDS) >= MAX_FAILURES_PER_CLIENT:
            return max(1, math.ceil(client_failures[client][0] + CLIENT_WINDOW_SECONDS - clock()))
        return None

    def new_session(response: Response, data: dict) -> str:
        sid = secrets.token_urlsafe(32)
        sessions[sid] = {**data, "seen": clock()}
        response.set_cookie(COOKIE, sid, httponly=True, secure=True, samesite="lax", path="/")
        return sid

    def current(sid: str | None) -> dict | None:
        s = sessions.get(sid or "")
        if s is None or clock() - s["seen"] > IDLE_TIMEOUT_SECONDS:
            sessions.pop(sid or "", None)
            return None
        s["seen"] = clock()
        return s

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/login")
    def login_page() -> dict:
        return {"form": "username, password"}  # no session before authentication

    @app.post("/register", status_code=201)
    def register(body: Credentials) -> dict:
        problem = password_problem(body.username, body.password)
        if problem:
            raise HTTPException(422, problem)
        if body.username in accounts:
            raise HTTPException(409, "username taken")
        add_user(body.username, body.password)
        return {"username": body.username}

    @app.post("/login")
    def login(body: Credentials, request: Request, response: Response, sid: str | None = Cookie(None, alias=COOKIE)):
        client = request.client.host if request.client else "unknown"
        wait = throttled(body.username, client)
        if wait is not None:
            raise HTTPException(429, "too many attempts", headers={"Retry-After": str(wait)})
        user = accounts.get(body.username)
        salt, expected = (user.salt, user.pw_hash) if user else (dummy_salt, dummy_hash)
        ok = hmac.compare_digest(hash_password(body.password, salt, scrypt_p), expected) and user is not None
        if not ok:
            user_failures[body.username].append(clock())
            client_failures[client].append(clock())
            raise HTTPException(401, GENERIC)
        user_failures.pop(body.username, None)
        sessions.pop(sid or "", None)  # whatever session the browser brought is gone
        new_session(response, {"user": body.username, "stage": "mfa_pending", "mfa_attempts": 0})
        return {"user": body.username, "mfa_required": True}

    @app.post("/mfa")
    def mfa(body: MfaIn, response: Response, sid: str | None = Cookie(None, alias=COOKIE)) -> dict:
        s = current(sid)
        if not s or s["stage"] != "mfa_pending":
            raise HTTPException(401, "log in first")
        user = accounts[s["user"]]
        now = clock()
        for step in (-1, 0, 1):  # one step of clock drift either way
            counter = int(now // 30) + step
            if counter > user.last_totp_step and hmac.compare_digest(body.code, totp(user.totp_secret, counter * 30)):
                user.last_totp_step = counter  # this code cannot be replayed
                sessions.pop(sid, None)
                new_session(response, {"user": user.username, "stage": "authenticated"})  # new id at each privilege change
                return {"mfa": True}
        s["mfa_attempts"] += 1
        if s["mfa_attempts"] >= MAX_MFA_ATTEMPTS:
            sessions.pop(sid, None)
            raise HTTPException(401, "too many wrong codes, log in again")
        raise HTTPException(401, "wrong code")

    @app.get("/me")
    def me(sid: str | None = Cookie(None, alias=COOKIE)) -> dict:
        s = current(sid)
        if not s or s["stage"] != "authenticated":
            raise HTTPException(401, "not logged in")
        return {"user": s["user"], "mfa": True}

    @app.post("/logout", status_code=204)
    def logout(response: Response, sid: str | None = Cookie(None, alias=COOKIE)) -> None:
        sessions.pop(sid or "", None)
        response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")

    return app


app = create_app(users={"alice": "correct-horse-battery-staple-9", "bob": "Tr0ub4dor&3-river-otter"})
