"""The account model: some fields belong to the user, others only to the server.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields

from pydantic import BaseModel, ConfigDict, Field


@dataclass
class Account:
    id: int
    email: str
    display_name: str
    role: str = "user"              # server-owned
    is_verified: bool = False       # server-owned (set by the e-mail verification flow)
    credit_cents: int = 0           # server-owned (set by payments)
    org_id: int = 1                 # server-owned (tenant boundary)

    def view(self) -> dict:
        return asdict(self)


SERVER_OWNED = ("id", "role", "is_verified", "credit_cents", "org_id")
ALL_FIELDS = tuple(f.name for f in fields(Account))


class SignUp(BaseModel):
    """FIXED input for sign-up: only what a new user may choose. Anything else is a 422."""
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+$")
    display_name: str = Field(min_length=1, max_length=80, pattern=r"\S")


class ProfileUpdate(BaseModel):
    """FIXED input for profile edits. Both may be left out, but ``str`` (not ``str | None``) refuses a null."""
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(default=None, min_length=1, max_length=80, pattern=r"\S")
    email: str = Field(default=None, min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+$")
