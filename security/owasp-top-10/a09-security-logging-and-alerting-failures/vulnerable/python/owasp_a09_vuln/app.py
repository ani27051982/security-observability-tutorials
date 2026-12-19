"""A service whose logs cannot tell you that you were attacked, and can be made to lie.

Author: Animesh Kumar Dubey

Deliberately vulnerable: binds to 127.0.0.1 and only runs inside the tests.

1. Log lines are f-strings in a plain-text format, so a username with ``\\n`` in it writes a second,
   forged line ("login succeeded for admin") that a reader or a SIEM parser takes as real.
2. A failed login logs the password that was tried: real users mistype their password by one
   character, so the log now holds near-passwords.
3. Access-control failures (403) and admin actions are not logged at all: probing and a deleted
   account leave no trace, and nobody can say who did it.
4. There are no counters and no thresholds: 500 failed logins in a minute look like 500 lines.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import logging
import os
import uuid

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

SALT = b"a09-demo-salt"


def _hash(password: str) -> bytes:
    return hashlib.scrypt(password.encode(), salt=SALT, n=2**14, r=8, p=1)


class Credentials(BaseModel):
    username: str
    password: str


def create_app(log_file: str | None = None) -> FastAPI:
    app = FastAPI(title="A09 service (vulnerable)")
    users = {"alice": _hash("correct-horse-battery-staple-9"), "admin": _hash("dev-only-not-a-secret"),
             "bob": _hash("plum-tractor-anvil-77")}
    buffer = io.StringIO()
    log = logging.getLogger(f"a09.vulnerable.{uuid.uuid4().hex}")
    log.propagate = False
    log.setLevel(logging.INFO)
    handlers: list[logging.Handler] = [logging.StreamHandler(buffer)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    for h in handlers:
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(h)
    app.state.log_buffer, app.state.users = buffer, users

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/login")
    def login(body: Credentials) -> dict:
        expected = users.get(body.username)
        if expected is None or not hmac.compare_digest(_hash(body.password), expected):
            log.info(f"login failed for {body.username} (password={body.password})")  # forged lines, leaked passwords
            raise HTTPException(401, "invalid username or password")
        log.info(f"login succeeded for {body.username}")
        return {"user": body.username}

    @app.delete("/admin/users/{name}")
    def delete_user(name: str, x_user: str = Header(...)) -> dict:
        if x_user != "admin":
            raise HTTPException(403, "admins only")  # nothing logged: probing is invisible
        if users.pop(name, None) is None:
            raise HTTPException(404, "unknown user")
        return {"deleted": name}  # nothing logged: who deleted bob?

    return app


app = create_app(log_file=os.environ.get("A09_LOG_FILE"))
