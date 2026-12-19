"""Build and plugin service with routing, a hash-pinned lock and signed plugins (OWASP A03:2025, fixed).

Author: Animesh Kumar Dubey

Every refusal is answered with 422 and its reason code, and logged as one ``security_event`` JSON line.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from owasp_a03_fixed.supply import Catalog, PluginStore, Policy, SupplyChainError, resolve

log = logging.getLogger("owasp_a03_fixed.security")


class ResolveRequest(BaseModel):
    name: str


class PluginUpload(BaseModel):
    name: str
    version: str
    artifact_b64: str
    sha256: str | None = None  # ignored: the digest is computed from the artifact
    signature_b64: str | None = None
    key_id: str | None = None


def create_app(catalog: Catalog | None = None, policy: Policy | None = None,
               trusted_keys: dict[str, Ed25519PublicKey] | None = None) -> FastAPI:
    catalog = catalog or {}
    policy = policy or Policy(routes={}, lock={})
    store = PluginStore(trusted_keys or {})
    app = FastAPI(title="A03 fixed")

    def refuse(e: SupplyChainError, **fields) -> HTTPException:
        log.warning(json.dumps({"security_event": "supply_chain_refused", "reason": e.code, **fields}, sort_keys=True))
        return HTTPException(422, {"reason": e.code, "detail": str(e)})

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/dependencies/resolve")
    def resolve_dependency(req: ResolveRequest) -> dict:
        try:
            return vars(resolve(req.name, catalog, policy))
        except SupplyChainError as e:
            raise refuse(e, package=req.name) from None

    @app.post("/plugins")
    def upload_plugin(up: PluginUpload) -> dict:
        try:
            artifact = base64.b64decode(up.artifact_b64, validate=True)
        except binascii.Error:
            raise HTTPException(400, "artifact_b64 is not base64") from None
        try:
            return store.install(up.name, up.version, artifact, up.signature_b64, up.key_id)
        except SupplyChainError as e:
            raise refuse(e, package=up.name, version=up.version) from None

    @app.get("/plugins")
    def list_plugins() -> dict:
        return store.installed

    return app
