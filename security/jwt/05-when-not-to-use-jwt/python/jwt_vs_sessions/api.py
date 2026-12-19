"""Both mechanisms behind one app, so the same actions can be compared over HTTP.

Author: Animesh Kumar Dubey

* ``/session/*``: the session id travels in an HttpOnly, SameSite=Lax cookie;
* ``/jwt/*``: the token travels in ``Authorization: Bearer``; ``/jwt/logout`` can only tell the
  client to forget it;
* ``POST /admin/ban/{sub}``: deletes the user's sessions at once; JWTs already issued keep working.
"""

from __future__ import annotations

import jwt
from fastapi import Cookie, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

from .measure import permissions
from .sessions import SessionStore
from .tokens import JwtAuth


class Login(BaseModel):
    sub: str
    permissions: int = 0


def create_app(store: SessionStore | None = None, auth: JwtAuth | None = None) -> FastAPI:
    store, auth = store or SessionStore(), auth or JwtAuth()
    app = FastAPI(title="Sessions vs JWT")
    banned: set[str] = set()

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/session/login")
    def session_login(req: Login, response: Response) -> dict:
        sid = store.create(req.sub, {"permissions": permissions(req.permissions)})
        response.set_cookie("sid", sid, httponly=True, secure=True, samesite="lax", path="/")
        return {"sub": req.sub}

    @app.get("/session/me")
    def session_me(sid: str = Cookie(default="")) -> dict:
        s = store.get(sid)
        if s is None:
            raise HTTPException(401, "no session")
        return {"sub": s.sub, "permissions": len(s.data["permissions"])}

    @app.post("/session/logout")
    def session_logout(response: Response, sid: str = Cookie(default="")) -> dict:
        response.delete_cookie("sid", path="/")
        return {"revoked": store.revoke(sid)}

    @app.post("/jwt/login")
    def jwt_login(req: Login) -> dict:
        token = auth.issue(req.sub, {"permissions": permissions(req.permissions)})
        return {"access_token": token, "bytes": len(token)}

    @app.get("/jwt/me")
    def jwt_me(authorization: str = Header(default="")) -> dict:
        try:
            claims = auth.verify(authorization.removeprefix("Bearer "))
        except jwt.InvalidTokenError as e:
            raise HTTPException(401, type(e).__name__) from e
        return {"sub": claims["sub"], "permissions": len(claims["permissions"]), "banned_but_valid": claims["sub"] in banned}

    @app.post("/jwt/logout")
    def jwt_logout() -> dict:
        return {"revoked": False, "note": "the client must forget the token; copies work until exp"}

    @app.post("/admin/ban/{sub}")
    def ban(sub: str) -> dict:
        banned.add(sub)
        return {"sessions_revoked": store.revoke_user(sub), "jwts_revoked": 0}

    return app


app = create_app()
