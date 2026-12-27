"""HTTP API over the record store: write and read records, rotate the KEK, re-wrap, retire old versions.

Author: Animesh Kumar Dubey

``uvicorn secrets_envelope.app:app`` uses a local key ring; with ORDERS_BAO_ADDR and ORDERS_BAO_TOKEN
it uses OpenBao transit key ``orders-kek`` as the KEK.
"""

from __future__ import annotations

import os
from dataclasses import asdict

from fastapi import Body, FastAPI, HTTPException

from .kek import Kek, KeyRetired, LocalKeyRing, TransitKek
from .store import RecordStore


def default_kek() -> Kek:
    if os.environ.get("ORDERS_BAO_ADDR"):
        import hvac

        return TransitKek(hvac.Client(url=os.environ["ORDERS_BAO_ADDR"], token=os.environ["ORDERS_BAO_TOKEN"]))
    return LocalKeyRing()


def create_app(kek: Kek | None = None) -> FastAPI:
    app = FastAPI(title="orders-envelope")
    store = RecordStore(kek or default_kek())

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.put("/records/{rid}")
    def put(rid: str, text: str = Body(..., media_type="text/plain")):
        store.put(rid, text.encode())
        return {"id": rid, "kek_version": store.kek.primary()}

    @app.get("/records/{rid}")
    def get(rid: str):
        if rid not in store.rows:
            raise HTTPException(404)
        try:
            return {"id": rid, "text": store.get(rid).decode()}
        except KeyRetired as e:
            raise HTTPException(410, f"record is encrypted under a retired key: {e}")

    @app.get("/records/{rid}/raw")
    def raw(rid: str):
        if rid not in store.rows:
            raise HTTPException(404)
        return {"id": rid, "envelope": store.rows[rid]}

    @app.post("/admin/rotate")
    def rotate():
        return {"primary": store.kek.rotate(), "records_by_kek_version": store.kek_versions()}

    @app.post("/admin/rewrap")
    def rewrap():
        return {**asdict(store.rewrap_all()), "records_by_kek_version": store.kek_versions()}

    @app.post("/admin/retire-below/{version}")
    def retire(version: int):
        try:
            store.kek.retire_below(version)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return {"retired_below": version}

    return app


app = create_app()
