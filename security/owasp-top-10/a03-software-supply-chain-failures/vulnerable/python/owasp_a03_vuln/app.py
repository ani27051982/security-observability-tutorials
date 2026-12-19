"""Build and plugin service that trusts its inputs (OWASP A03:2025, vulnerable).

Author: Animesh Kumar Dubey

``POST /dependencies/resolve`` picks the artifact a build would download; ``POST /plugins``
installs an uploaded plugin. The catalog of indexes is configured at startup (in the tests:
an internal index and a public one the attacker can publish to).
"""

from __future__ import annotations

import base64

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from owasp_a03_vuln.supply import Catalog, install_plugin, resolve


class ResolveRequest(BaseModel):
    name: str


class PluginUpload(BaseModel):
    name: str
    version: str
    artifact_b64: str
    sha256: str
    signature_b64: str | None = None  # accepted and ignored


def create_app(catalog: Catalog | None = None) -> FastAPI:
    catalog = catalog or {}
    plugins: dict[str, dict] = {}
    app = FastAPI(title="A03 vulnerable")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/dependencies/resolve")
    def resolve_dependency(req: ResolveRequest) -> dict:
        try:
            return vars(resolve(req.name, catalog))
        except LookupError as e:
            raise HTTPException(404, str(e)) from None

    @app.post("/plugins")
    def upload_plugin(up: PluginUpload) -> dict:
        try:
            return install_plugin(plugins, up.name, up.version, base64.b64decode(up.artifact_b64), up.sha256)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/plugins")
    def list_plugins() -> dict:
        return plugins

    return app
