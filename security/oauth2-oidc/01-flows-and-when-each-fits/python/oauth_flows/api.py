"""HTTP API for the flow advisor: the decision table and advice for one client profile.

Author: Animesh Kumar Dubey

    GET  /healthz
    GET  /flows          the table of grants and their OAuth 2.1 status
    POST /advise         {"name", "user_present", "can_keep_secret", "has_browser", "requested"}
"""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from .decision import EXAMPLES, FLOWS, ClientProfile, advise

app = FastAPI(title="OAuth flow advisor")


class ProfileIn(BaseModel):
    name: str = "client"
    user_present: bool
    can_keep_secret: bool
    has_browser: bool = True
    requested: str | None = None


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.get("/flows")
def flows() -> list[dict]:
    return FLOWS


@app.get("/examples")
def examples() -> list[dict]:
    return [{"client": p.name, **advise(p).as_dict()} for p in EXAMPLES]


@app.post("/advise")
def advise_one(profile: ProfileIn) -> dict:
    return advise(ClientProfile(**profile.model_dump())).as_dict()
