"""The orders API on dynamic credentials: every connection uses whatever user the keeper holds now.

Author: Animesh Kumar Dubey

Environment: ORDERS_BAO_ADDR, ORDERS_BAO_TOKEN (in production: Kubernetes or AppRole auth, not a
token), ORDERS_DB_HOST, ORDERS_DB_PORT, ORDERS_DB_NAME, ORDERS_LEASE_INCREMENT (seconds).
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .leases import LeaseKeeper, LeaseManager


def connect(keeper: LeaseKeeper, host: str, port: int, dbname: str):
    import psycopg

    return psycopg.connect(keeper.current.dsn(host, port, dbname), connect_timeout=5)


def create_app(keeper_factory=None, connector=connect) -> FastAPI:
    env = os.environ
    host, port, dbname = env.get("ORDERS_DB_HOST", "127.0.0.1"), int(env.get("ORDERS_DB_PORT", "5432")), \
        env.get("ORDERS_DB_NAME", "orders")

    def default_keeper() -> LeaseKeeper:
        import hvac

        client = hvac.Client(url=env["ORDERS_BAO_ADDR"], token=env["ORDERS_BAO_TOKEN"])
        return LeaseKeeper(LeaseManager(client), increment=int(env.get("ORDERS_LEASE_INCREMENT", "3600")))

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        keeper = (keeper_factory or default_keeper)()
        keeper.start()
        app.state.keeper = keeper
        yield
        keeper.stop(revoke=True)

    app = FastAPI(title="orders-dyndb", lifespan=lifespan)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/db-user")
    def db_user():
        k: LeaseKeeper = app.state.keeper
        return {"username": k.current.username, "ttl": k.current.ttl, "renewals": k.renewals,
                "rotations": k.rotations}

    @app.post("/orders")
    def create_order(item: str):
        with connector(app.state.keeper, host, port, dbname) as conn:
            row = conn.execute("INSERT INTO orders (item, created_by) VALUES (%s, current_user) "
                               "RETURNING id, created_by", (item,)).fetchone()
        return {"id": row[0], "created_by": row[1]}

    return app


app = create_app()
