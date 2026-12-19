"""The two binders. The vulnerable one is three lines and looks harmless in review.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from .models import ALL_FIELDS, Account, ProfileUpdate, SignUp


def bind_everything(account: Account, body: dict) -> Account:
    """VULNERABLE: every key that names a field is copied, server-owned fields included."""
    for key, value in body.items():
        if key in ALL_FIELDS:
            setattr(account, key, value)
    return account


def create_everything(next_id: int, body: dict) -> Account:
    """VULNERABLE: ``Account(**body)``: the client may send role, is_verified, credit_cents, even id."""
    return Account(**{"id": next_id, **{k: v for k, v in body.items() if k in ALL_FIELDS}})


def bind_profile(account: Account, update: ProfileUpdate) -> Account:
    """FIXED: copy only the fields the DTO declares and the client actually sent."""
    for key, value in update.model_dump(exclude_unset=True).items():
        setattr(account, key, value)
    return account


def create_from_signup(next_id: int, signup: SignUp) -> Account:
    """FIXED: server-owned fields take server values, whatever the request said."""
    return Account(id=next_id, email=signup.email, display_name=signup.display_name)
