"""The same login service with the authentication controls that stop each failure.

Author: Animesh Kumar Dubey

1. One generic error for every failed login; a per-username lockout (5 failures, 15 minutes)
   and a per-client throttle (20 failures in 10 minutes) answer 429 with ``Retry-After``. Both
   count the *submitted* username, so they work the same for accounts that do not exist, and
   both count an attempt before the hash, so parallel guesses cannot slip past the check. A name
   nobody tried within the window is forgotten, so made-up names cannot fill the memory.
2. Unknown usernames are hashed against a dummy hash, so both paths cost one scrypt.
3. Login issues a new session id and deletes the old one; the cookie is ``__Host-sid``
   (HttpOnly, Secure, SameSite=Lax, no Domain), so a subdomain cannot plant it.
4. ``/register`` needs 12..128 characters, not on the common-password list, not the username.
5. After the password the session is ``mfa_pending``: ``/me`` answers 401 until a TOTP code is
   verified. Codes are compared with ``hmac.compare_digest``, a used time step cannot be reused,
   and 5 wrong codes end the session. 10 wrong codes for one user within 24 hours, over any number
   of logins and sessions, answer 429 with ``Retry-After``; only a right code clears that count.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from importlib import resources
from typing import Callable

from fastapi import Cookie, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

SCRYPT = {"n": 2**14, "r": 8, "p": 5}
COOKIE = "__Host-sid"
MAX_FAILURES_PER_USER, LOCKOUT_SECONDS = 5, 15 * 60
MAX_FAILURES_PER_CLIENT, CLIENT_WINDOW_SECONDS = 20, 10 * 60
MAX_MFA_ATTEMPTS = 5  # per session
MAX_MFA_FAILURES_PER_USER, MFA_WINDOW_SECONDS = 10, 24 * 60 * 60  # over all sessions
IDLE_TIMEOUT_SECONDS = 15 * 60
MIN_PASSWORD, MAX_PASSWORD = 12, 128
MAX_USERNAME = 128  # names are kept in the counters whether or not they exist
COMMON = frozenset(resources.files(__package__).joinpath("common_passwords.txt").read_text().split())
GENERIC = "invalid username or password"


def hash_password(password: str, salt: bytes, p: int) -> bytes:
    # JSON can carry half a surrogate pair ("\\ud800"), which plain UTF-8 refuses: a wrong password, not a crash
    return hashlib.scrypt(password.encode("utf-8", "surrogatepass"), salt=salt, n=SCRYPT["n"], r=SCRYPT["r"], p=p, maxmem=64 * 2**20)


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
    username: str = Field(max_length=MAX_USERNAME)
    password: str


class MfaIn(BaseModel):
    code: str


def create_app(users: dict[str, str] | None = None, clock: Callable[[], float] = time.time,
               scrypt_p: int = SCRYPT["p"]) -> FastAPI:
    app = FastAPI(title="A07 login (fixed)")
    accounts: dict[str, User] = {}
    sessions: OrderedDict[str, dict] = OrderedDict()  # the session used last is last: idle ones are at the front
    sessions_lock = threading.Lock()  # taken after ``counting`` where both are needed
    # When each name failed, the name with the latest failure last. Expired names are therefore at the front.
    user_failures: OrderedDict[str, deque] = OrderedDict()
    client_failures: OrderedDict[str, deque] = OrderedDict()
    mfa_failures: OrderedDict[str, deque] = OrderedDict()
    counting = threading.Lock()  # FastAPI runs these endpoints in threads: check and count in one step
    app.state.accounts, app.state.sessions = accounts, sessions
    app.state.failures = {"user": user_failures, "client": client_failures, "mfa": mfa_failures}
    dummy_salt = os.urandom(16)
    dummy_hash = hash_password(secrets.token_urlsafe(16), dummy_salt, scrypt_p)

    def add_user(username: str, password: str) -> bool:
        """False when the name is taken, also when another request took it while this one was hashing."""
        salt = os.urandom(16)
        user = User(username, salt, hash_password(password, salt, scrypt_p), os.urandom(20))
        return accounts.setdefault(username, user) is user

    for name, pw in (users or {}).items():
        add_user(name, pw)

    def wait_for(failures: OrderedDict[str, deque], name: str, limit: int, window: float) -> int | None:
        """Seconds until ``name`` has fewer than ``limit`` failures in the window, or None if it does now."""
        start = clock() - window
        while failures and next(iter(failures.values()))[-1] <= start:
            failures.popitem(last=False)  # its latest failure has expired, so it can no longer refuse anybody
        events = failures.get(name, ())
        while events and events[0] <= start:
            events.popleft()
        if not events:
            failures.pop(name, None)  # possible behind the front when succeeded() took the latest failure back
        return None if len(events) < limit else max(1, math.ceil(events[0] - start))

    def count(failures: OrderedDict[str, deque], name: str) -> None:
        failures.setdefault(name, deque()).append(clock())
        failures.move_to_end(name)

    def attempt(username: str, client: str) -> int | None:
        """Seconds to wait, or None: the login may go ahead and counts as a failure until it succeeds."""
        with counting:
            waits = (wait_for(user_failures, username, MAX_FAILURES_PER_USER, LOCKOUT_SECONDS),
                     wait_for(client_failures, client, MAX_FAILURES_PER_CLIENT, CLIENT_WINDOW_SECONDS))
            if waits == (None, None):  # a refused attempt is not counted and leaves nothing behind
                count(user_failures, username)
                count(client_failures, client)
            return waits[0] or waits[1]

    def succeeded(username: str, client: str) -> None:
        with counting:
            user_failures.pop(username, None)
            events = client_failures.get(client)
            if events:
                events.pop()  # take back this one attempt, not the client's failures
                if not events:
                    del client_failures[client]

    def idle(s: dict) -> bool:
        return clock() - s["seen"] > IDLE_TIMEOUT_SECONDS

    def end_session(sid: str | None) -> None:
        with sessions_lock:
            sessions.pop(sid or "", None)

    def new_session(response: Response, data: dict) -> str:
        sid = secrets.token_urlsafe(32)
        with sessions_lock:
            while sessions and idle(next(iter(sessions.values()))):
                sessions.popitem(last=False)  # a browser that never came back would keep its session for ever
            sessions[sid] = {**data, "seen": clock()}
        response.set_cookie(COOKIE, sid, httponly=True, secure=True, samesite="lax", path="/")
        return sid

    def current(sid: str | None) -> dict | None:
        with sessions_lock:
            s = sessions.get(sid or "")
            if s is None or idle(s):
                sessions.pop(sid or "", None)
                return None
            s["seen"] = clock()
            sessions.move_to_end(sid)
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
        if body.username in accounts or not add_user(body.username, body.password):
            raise HTTPException(409, "username taken")
        return {"username": body.username}

    @app.post("/login")
    def login(body: Credentials, request: Request, response: Response, sid: str | None = Cookie(None, alias=COOKIE)):
        client = request.client.host if request.client else "unknown"
        wait = attempt(body.username, client)
        if wait is not None:
            raise HTTPException(429, "too many attempts", headers={"Retry-After": str(wait)})
        user = accounts.get(body.username)
        salt, expected = (user.salt, user.pw_hash) if user else (dummy_salt, dummy_hash)
        ok = hmac.compare_digest(hash_password(body.password, salt, scrypt_p), expected) and user is not None
        if not ok:
            raise HTTPException(401, GENERIC)
        succeeded(body.username, client)  # the password count only: wrong codes stay counted
        end_session(sid)  # whatever session the browser brought is gone
        new_session(response, {"user": body.username, "stage": "mfa_pending", "mfa_attempts": 0})
        return {"user": body.username, "mfa_required": True}

    @app.post("/mfa")
    def mfa(body: MfaIn, response: Response, sid: str | None = Cookie(None, alias=COOKIE)) -> dict:
        with counting:  # the session, both counts and the used step change together
            s = current(sid)
            if not s or s["stage"] != "mfa_pending":
                raise HTTPException(401, "log in first")
            user = accounts[s["user"]]
            wait = wait_for(mfa_failures, user.username, MAX_MFA_FAILURES_PER_USER, MFA_WINDOW_SECONDS)
            if wait is not None:  # before the comparison: a right guess must not work now either
                raise HTTPException(429, "too many wrong codes", headers={"Retry-After": str(wait)})
            now = clock()
            for step in (-1, 0, 1):  # one step of clock drift either way
                counter = int(now // 30) + step
                if counter > user.last_totp_step and hmac.compare_digest(
                        body.code.encode("utf-8", "surrogatepass"), totp(user.totp_secret, counter * 30).encode()):
                    user.last_totp_step = counter  # this code cannot be replayed
                    mfa_failures.pop(user.username, None)
                    end_session(sid)
                    new_session(response, {"user": user.username, "stage": "authenticated"})  # new id at each privilege change
                    return {"mfa": True}
            count(mfa_failures, user.username)
            s["mfa_attempts"] += 1
            if s["mfa_attempts"] >= MAX_MFA_ATTEMPTS:
                end_session(sid)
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
        end_session(sid)
        response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")

    return app


app = create_app(users={"alice": "correct-horse-battery-staple-9", "bob": "Tr0ub4dor&3-river-otter"})
