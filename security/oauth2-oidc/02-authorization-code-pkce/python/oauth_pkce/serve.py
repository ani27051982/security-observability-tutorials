"""The client app configured from the environment (``uvicorn oauth_pkce.serve:app``), for Keycloak.

Author: Animesh Kumar Dubey

KEYCLOAK_URL (default http://127.0.0.1:8080), KEYCLOAK_REALM (oauth2-oidc), CLIENT_ID (flows-web),
REDIRECT_URI (http://127.0.0.1:8402/callback).
"""

from .client import ClientConfig, create_client

app = create_client(ClientConfig.from_env())
