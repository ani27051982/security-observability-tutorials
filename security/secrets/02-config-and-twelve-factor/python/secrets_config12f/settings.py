"""The service's settings: typed, validated, secrets wrapped in ``SecretStr``, loaded or refused.

Author: Animesh Kumar Dubey

This is what pydantic-settings does, written out so every step is visible: plain settings come from
the environment, secrets are looked up in each source in order, and a missing secret stops the
process before it opens a port. The error names every missing secret and where it was looked for,
and contains no value.
"""

from __future__ import annotations

import os
from typing import Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from .sources import EnvSource, Source

SECRET_FIELDS = ("db_password", "payments_api_key")


class Settings(BaseModel):
    # hide_input_in_errors: by default a ValidationError prints input_value='<the secret>' even for a
    # SecretStr field (a too-short key ends up in the crash log). This keeps only the message.
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    db_host: str = "127.0.0.1"
    db_user: str = "orders"
    db_password: SecretStr
    payments_api_key: SecretStr = Field(min_length=16)
    log_level: str = "INFO"


class MissingSecrets(RuntimeError):
    def __init__(self, missing: dict[str, list[str]]):
        self.missing = missing
        lines = [f"  {name}: looked in {', '.join(where)}" for name, where in missing.items()]
        super().__init__("refusing to start, missing secrets:\n" + "\n".join(lines))


def load_settings(sources: Sequence[Source], environ: Mapping[str, str] | None = None) -> Settings:
    """First source that has a secret wins; plain settings come from ORDERS_* variables."""
    environ = os.environ if environ is None else environ
    plain = EnvSource(environ)
    values: dict[str, object] = {}
    for name in ("db_host", "db_user", "log_level"):
        if (v := plain.get(name)) is not None:
            values[name] = v
    missing: dict[str, list[str]] = {}
    for name in SECRET_FIELDS:
        for src in sources:
            if (v := src.get(name)) is not None:
                values[name] = v
                break
        else:
            missing[name] = [s.describe(name) for s in sources]
    if missing:
        raise MissingSecrets(missing)
    return Settings(**values)


def secret_values(settings: Settings) -> list[str]:
    """The raw secret values, for the log redactor only."""
    return [getattr(settings, f).get_secret_value() for f in SECRET_FIELDS]
