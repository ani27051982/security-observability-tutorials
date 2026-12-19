"""The relying party: discovery, the code flow through Authlib, and every ID token check by name.

Author: Animesh Kumar Dubey

Authlib's ``AsyncOAuth2Client`` builds the authorization URL (with PKCE S256) and redeems the
code. The ID token is checked here, step by step, with joserfc (Authlib's JOSE library), so each
rule of OpenID Connect Core section 3.1.3.7 has its own line and its own error:

1. ``alg`` is one we expect (RS256), never ``none`` or HS256 with a public key as the secret;
2. the signature verifies with a key from the provider's JWKS (refetched once for a new ``kid``);
3. ``iss`` equals the issuer we configured, exactly;
4. ``aud`` contains our client_id, and ``azp`` is our client_id when present;
5. ``exp`` is in the future and ``iat`` is not, with 60 s of leeway for clock skew;
6. ``nonce`` equals the one we sent with this login;
7. ``at_hash`` matches the access token that came with it (left half of its SHA-256).

Userinfo answers come with no signature, so its ``sub`` must equal the ID token's ``sub``
(section 5.3.2) or an attacker who swaps the access token swaps the user.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
import urllib.parse
from dataclasses import dataclass

import httpx
from authlib.integrations.httpx_client import AsyncOAuth2Client
from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

ALGORITHMS = ["RS256"]
LEEWAY_S = 60


class IdTokenError(Exception):
    """An ID token (or a userinfo answer) that must not log anyone in."""


@dataclass
class RpConfig:
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    post_logout_redirect_uri: str
    scope: str = "openid profile email"


def at_hash(access_token: str) -> str:
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode()


class RelyingParty:
    def __init__(self, cfg: RpConfig, transport: httpx.AsyncBaseTransport | None = None, clock=time.time):
        self.cfg = cfg
        self.transport = transport
        self.clock = clock
        self._metadata: dict | None = None
        self._keys: KeySet | None = None
        self.jwks_fetches = 0

    def _http(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport, timeout=10)

    def oauth(self) -> AsyncOAuth2Client:
        return AsyncOAuth2Client(self.cfg.client_id, self.cfg.client_secret, scope=self.cfg.scope,
                                 redirect_uri=self.cfg.redirect_uri, code_challenge_method="S256",
                                 token_endpoint_auth_method="client_secret_basic", transport=self.transport,
                                 timeout=10)

    async def metadata(self) -> dict:
        if self._metadata is None:
            url = self.cfg.issuer.rstrip("/") + "/.well-known/openid-configuration"
            async with self._http() as c:
                doc = (await c.get(url)).json()
            # OIDC Discovery 4.3: the document must be about the issuer we asked for
            if doc.get("issuer") != self.cfg.issuer:
                raise IdTokenError(f"discovery issuer {doc.get('issuer')!r} is not {self.cfg.issuer!r}")
            self._metadata = doc
        return self._metadata

    async def keys(self, refresh: bool = False) -> KeySet:
        if self._keys is None or refresh:
            async with self._http() as c:
                data = (await c.get((await self.metadata())["jwks_uri"])).json()
            self.jwks_fetches += 1
            # import only signing keys we can use (Keycloak also publishes an RSA-OAEP encryption key)
            self._keys = KeySet.import_key_set({"keys": [k for k in data["keys"] if k.get("use", "sig") == "sig"]})
        return self._keys

    async def authorization_url(self, state: str, nonce: str, code_verifier: str) -> str:
        endpoint = (await self.metadata())["authorization_endpoint"]
        async with self.oauth() as client:
            url, _ = client.create_authorization_url(endpoint, state=state, nonce=nonce, code_verifier=code_verifier)
        return url

    async def exchange(self, code: str, code_verifier: str) -> dict:
        async with self.oauth() as client:
            return dict(await client.fetch_token((await self.metadata())["token_endpoint"], code=code,
                                                 code_verifier=code_verifier, grant_type="authorization_code"))

    async def validate_id_token(self, id_token: str, nonce: str, access_token: str | None = None) -> dict:
        try:
            header = jws.extract_compact(id_token.encode()).protected  # parsed, not trusted yet
        except (JoseError, ValueError) as e:
            raise IdTokenError(f"not a JWT: {e}") from e
        if header.get("alg") not in ALGORITHMS:
            raise IdTokenError(f"alg {header.get('alg')!r} is not allowed")
        keys = await self.keys()
        if header.get("kid") and not any(k.kid == header["kid"] for k in keys.keys):
            keys = await self.keys(refresh=True)  # the provider rotated its keys
        try:
            claims = jwt.decode(id_token, keys, algorithms=ALGORITHMS).claims
        except JoseError as e:
            raise IdTokenError(f"signature: {e.error}") from e
        now = self.clock()
        if claims.get("iss") != self.cfg.issuer:
            raise IdTokenError(f"iss {claims.get('iss')!r} is not {self.cfg.issuer!r}")
        aud = claims.get("aud")
        if self.cfg.client_id not in (aud if isinstance(aud, list) else [aud]):
            raise IdTokenError(f"aud {aud!r} does not contain {self.cfg.client_id!r}")
        if claims.get("azp", self.cfg.client_id) != self.cfg.client_id:
            raise IdTokenError(f"azp {claims['azp']!r} is another client")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] + LEEWAY_S < now:
            raise IdTokenError("expired")
        if not isinstance(claims.get("iat"), (int, float)) or claims["iat"] - LEEWAY_S > now:
            raise IdTokenError("issued in the future")
        if not claims.get("sub"):
            raise IdTokenError("no sub")
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise IdTokenError("nonce does not match this login")
        if access_token and "at_hash" in claims and not hmac.compare_digest(claims["at_hash"], at_hash(access_token)):
            raise IdTokenError("at_hash does not match the access token")
        return claims

    async def userinfo(self, access_token: str, expected_sub: str) -> dict:
        async with self._http() as c:
            r = await c.get((await self.metadata())["userinfo_endpoint"],
                            headers={"Authorization": f"Bearer {access_token}"})
        if r.status_code != 200:
            raise IdTokenError(f"userinfo answered {r.status_code}")
        info = r.json()
        if info.get("sub") != expected_sub:
            raise IdTokenError("userinfo sub differs from the ID token's sub")
        return info

    async def end_session_url(self, id_token: str, state: str) -> str:
        """RP-initiated logout 1.0: id_token_hint says which session, the redirect must be registered."""
        params = {"id_token_hint": id_token, "post_logout_redirect_uri": self.cfg.post_logout_redirect_uri,
                  "state": state, "client_id": self.cfg.client_id}
        return (await self.metadata())["end_session_endpoint"] + "?" + urllib.parse.urlencode(params)
