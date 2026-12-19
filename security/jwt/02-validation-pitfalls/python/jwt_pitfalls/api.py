"""HTTP surface: the same request validated three ways.

Author: Animesh Kumar Dubey

* ``GET /naive/me``        naive validator, keys from SQL (injectable kid)
* ``GET /naive-files/me``  naive validator, keys from files (traversable kid)
* ``GET /strict/me``       strict validator
* ``GET /.well-known/public.pem`` and ``GET /static/robots.txt``: public on purpose, they are all
  an attacker needs.
* ``POST /token``: a legitimate token for tests and demos.
"""

from __future__ import annotations

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from . import naive, strict
from .lab import Lab


class TokenRequest(BaseModel):
    sub: str
    aud: str | None = None


def create_app(lab: Lab | None = None) -> FastAPI:
    lab = lab or Lab()
    app = FastAPI(title="JWT validation pitfalls")
    app.state.lab = lab

    def bearer(value: str) -> str:
        if not value.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token")
        return value.removeprefix("Bearer ")

    def run(validator, authorization: str) -> dict:
        try:
            claims = validator.validate(bearer(authorization))
        except (naive.Rejected, strict.Rejected) as e:
            raise HTTPException(401, f"rejected: {e}") from e
        return {"sub": claims.get("sub"), "role": claims.get("role", "user")}

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/.well-known/public.pem", response_class=PlainTextResponse)
    def public_pem() -> str:
        return lab.public_pem.decode()

    @app.get("/static/robots.txt", response_class=PlainTextResponse)
    def robots() -> str:
        return (lab.root / "public" / "robots.txt").read_text()

    @app.post("/token")
    def token(req: TokenRequest) -> dict:
        return {"access_token": lab.issue(req.sub, aud=req.aud or "orders-api")}

    @app.get("/naive/me")
    def naive_sql(authorization: str = Header(default="")) -> dict:
        return run(lab.naive_sql, authorization)

    @app.get("/naive-files/me")
    def naive_files(authorization: str = Header(default="")) -> dict:
        return run(lab.naive_files, authorization)

    @app.get("/strict/me")
    def strict_me(authorization: str = Header(default="")) -> dict:
        return run(lab.strict, authorization)

    return app


app = create_app()
