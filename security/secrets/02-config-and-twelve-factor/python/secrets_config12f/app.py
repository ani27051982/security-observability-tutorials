"""The orders API: loads its settings at start, refuses to start without its secrets, never logs them.

Author: Animesh Kumar Dubey

``uvicorn secrets_config12f.app:app`` reads ORDERS_* variables, ``*_FILE`` pointers, the folder in
ORDERS_SECRETS_DIR, and (if ORDERS_BAO_ADDR is set) the KV secret ``orders`` in OpenBao.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import redact
from .settings import Settings, load_settings, secret_values
from .sources import EnvSource, FileSource, Source, StoreSource, openbao_reader

log = logging.getLogger("orders")


def default_sources(environ=None) -> list[Source]:
    environ = os.environ if environ is None else environ
    sources: list[Source] = [FileSource(environ.get("ORDERS_SECRETS_DIR"), environ)]
    if environ.get("ORDERS_BAO_ADDR"):
        reader = openbao_reader(environ["ORDERS_BAO_ADDR"], environ.get("ORDERS_BAO_TOKEN", ""))
        sources.append(StoreSource(reader, "orders"))
    sources.append(EnvSource(environ))  # last: files and the store win over plain variables
    return sources


def create_app(settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        s = settings or load_settings(default_sources())
        redact.install(secret_values(s))
        app.state.settings = s
        log.warning("connecting to postgresql://%s:%s@%s/orders", s.db_user, s.db_password.get_secret_value(),
                    s.db_host)  # a classic mistake; the filter removes the password
        yield

    app = FastAPI(title="orders", lifespan=lifespan)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/config")
    def config():
        s: Settings = app.state.settings
        return {"db_host": s.db_host, "db_user": s.db_user, "db_password": str(s.db_password),
                "payments_api_key": str(s.payments_api_key), "log_level": s.log_level}

    return app


app = create_app()
