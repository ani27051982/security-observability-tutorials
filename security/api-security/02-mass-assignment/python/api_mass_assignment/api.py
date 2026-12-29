"""HTTP: sign-up and profile edits, under /vulnerable and /fixed.

Author: Animesh Kumar Dubey

The fixed endpoints answer 422 and name the unexpected field. Rejecting (rather than silently
dropping) is deliberate: an honest client learns about its bug, and a probing attacker shows up
in the logs as a burst of 422s.
"""

from __future__ import annotations

import itertools
import json
import secrets

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request

from . import binding
from .models import Account, ProfileUpdate, SignUp


async def valid_text(request: Request) -> None:
    """JSON can carry half a surrogate pair ("\\ud800"). UTF-8 cannot, so once stored it would break every later answer."""
    try:
        json.dumps(json.loads(await request.body() or b"null"), ensure_ascii=False).encode()
    except UnicodeEncodeError:
        raise HTTPException(400, "the text is not valid Unicode") from None
    except (ValueError, RecursionError):
        pass  # not JSON: the endpoint's own checks answer that


def create_app() -> FastAPI:
    app = FastAPI(title="Mass assignment", dependencies=[Depends(valid_text)])
    accounts: dict[int, Account] = {}
    tokens: dict[str, int] = {}
    ids = itertools.count(1)

    def issue(account: Account) -> dict:
        accounts[account.id] = account
        token = secrets.token_urlsafe(24)
        tokens[token] = account.id
        return {"token": token, "account": account.view()}

    def me(authorization: str = Header(default="")) -> Account:
        uid = tokens.get(authorization.removeprefix("Bearer "))
        if uid is None:
            raise HTTPException(401, "unauthenticated")
        return accounts[uid]

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/vulnerable/signup")
    def v_signup(body: dict = Body(...)) -> dict:
        return issue(binding.create_everything(next(ids), body))

    @app.patch("/vulnerable/users/me")
    def v_update(body: dict = Body(...), account: Account = Depends(me)) -> dict:
        return binding.bind_everything(account, body).view()

    @app.post("/fixed/signup")
    def f_signup(body: SignUp) -> dict:
        return issue(binding.create_from_signup(next(ids), body))

    @app.patch("/fixed/users/me")
    def f_update(body: ProfileUpdate, account: Account = Depends(me)) -> dict:
        return binding.bind_profile(account, body).view()

    @app.get("/users/me")
    def get_me(account: Account = Depends(me)) -> dict:
        return account.view()

    return app


app = create_app()
