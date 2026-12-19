"""The HTTP requests each grant sends, built from plain values so tests can send them anywhere.

Author: Animesh Kumar Dubey

Every function returns what goes on the wire (a URL, or the form body of a POST to the token or
device endpoint). Nothing here talks to the network; ``device.poll_for_token`` and the tests do.
"""

from __future__ import annotations

import urllib.parse

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def authorize_url(auth_endpoint: str, client_id: str, redirect_uri: str, scope: str, state: str,
                  code_challenge: str | None = None, response_type: str = "code", nonce: str | None = None) -> str:
    """The front-channel request: where the browser is sent to sign in."""
    params = {"response_type": response_type, "client_id": client_id, "redirect_uri": redirect_uri,
              "scope": scope, "state": state}
    if code_challenge:
        params |= {"code_challenge": code_challenge, "code_challenge_method": "S256"}
    if nonce:
        params["nonce"] = nonce
    return auth_endpoint + "?" + urllib.parse.urlencode(params)


def code_exchange(code: str, redirect_uri: str, client_id: str, code_verifier: str) -> dict:
    """Back channel: trade the code (and the PKCE verifier) for tokens."""
    return {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
            "client_id": client_id, "code_verifier": code_verifier}


def client_credentials(scope: str | None = None) -> dict:
    """The client authenticates itself (HTTP Basic or a signed JWT); the body only names the grant."""
    return {"grant_type": "client_credentials", **({"scope": scope} if scope else {})}


def device_authorization(client_id: str, scope: str) -> dict:
    """Step 1 of RFC 8628: ask for a device_code (for polling) and a user_code (for the human)."""
    return {"client_id": client_id, "scope": scope}


def device_token(client_id: str, device_code: str) -> dict:
    """Step 3 of RFC 8628: poll the token endpoint with the device_code."""
    return {"grant_type": DEVICE_GRANT, "client_id": client_id, "device_code": device_code}


def password(client_id: str, username: str, secret: str, scope: str = "openid") -> dict:
    """The removed password grant, kept only so the tests can show the server refusing it."""
    return {"grant_type": "password", "client_id": client_id, "username": username, "password": secret,
            "scope": scope}
