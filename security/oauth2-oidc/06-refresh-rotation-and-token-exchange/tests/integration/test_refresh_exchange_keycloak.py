"""Integration: Keycloak's refresh-token rotation and reuse detection, and its standard token exchange (V2).

Author: Animesh Kumar Dubey

The realm sets ``revokeRefreshToken: true`` and ``refreshTokenMaxReuse: 0``: every refresh rotates,
and a second use of a refresh token ends the whole session. ``orders-api`` has
``standard.token.exchange.enabled``; so has ``reporting-job``, which never receives user tokens.
"""

import httpx
import pytest

from oauth_testkit import claims_of, client_secret, user_tokens
from oauth_refresh_exchange.exchange import ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE


def refresh(kc, token, client="orders-spa"):
    r = httpx.post(kc.token_url, data={"grant_type": "refresh_token", "client_id": client, "refresh_token": token},
                   timeout=20)
    return r.status_code, r.json()


def exchange(kc, subject, client, **extra):
    r = httpx.post(kc.token_url, auth=(client, client_secret(client)), timeout=20,
                   data={"grant_type": TOKEN_EXCHANGE, "subject_token": subject,
                         "subject_token_type": ACCESS_TOKEN_TYPE, **extra})
    return r.status_code, r.json()


def test_rotation_and_reuse_detection(keycloak):
    t = user_tokens(keycloak, "orders-spa", "alice", scope="openid orders.read")
    status, body = refresh(keycloak, t["refresh_token"])
    assert status == 200 and body["refresh_token"] != t["refresh_token"]
    newest = body["refresh_token"]
    assert refresh(keycloak, t["refresh_token"]) == (400, {"error": "invalid_grant",
                                                         "error_description": "Maximum allowed refresh token reuse exceeded"})
    # the reuse ended the session: the newest refresh token is dead too
    status, body = refresh(keycloak, newest)
    assert status == 400 and body["error"] == "invalid_grant"


def test_a_refresh_token_only_works_for_its_own_client(keycloak):
    t = user_tokens(keycloak, "orders-spa", "bob", scope="openid orders.read")
    status, body = refresh(keycloak, t["refresh_token"], client="flows-web")
    assert status == 400 and "Token client and authorized client don't match" in body["error_description"]


@pytest.fixture(scope="module")
def bobs_token(keycloak):
    return user_tokens(keycloak, "orders-spa", "bob", scope="openid orders.read")["access_token"]


def test_orders_api_exchanges_bobs_token_for_the_inventory_api(keycloak, bobs_token):
    assert claims_of(bobs_token)["aud"] == "orders-api"
    status, body = exchange(keycloak, bobs_token, "orders-api", audience="inventory-api", scope="inventory.read")
    assert status == 200 and body["issued_token_type"] == ACCESS_TOKEN_TYPE
    c = claims_of(body["access_token"])
    assert c["aud"] == "inventory-api" and c["azp"] == "orders-api" and c["preferred_username"] == "bob"
    assert "inventory.read" in c["scope"].split() and "orders.read" not in c["scope"].split()
    assert "act" not in c  # Keycloak's standard exchange does not record the actor; azp is the only trace


def test_exchange_refusals(keycloak, bobs_token):
    # the audience needs a client scope of the requester that maps it
    assert exchange(keycloak, bobs_token, "orders-api", audience="inventory-api") == \
        (400, {"error": "invalid_request", "error_description": "Requested audience not available: inventory-api"})
    # a client may only exchange tokens that were sent to it
    assert exchange(keycloak, bobs_token, "reporting-job", audience="orders-api") == \
        (403, {"error": "access_denied", "error_description": "Client is not within the token audience"})
    # and only if exchange is switched on for it
    status, body = exchange(keycloak, bobs_token, "inventory-api", audience="orders-api")
    assert status == 400 and body["error_description"] == "Standard token exchange is not enabled for the requested client"
    # asking for a refresh token through exchange is off by default
    status, body = exchange(keycloak, bobs_token, "orders-api", audience="inventory-api", scope="inventory.read",
                            requested_token_type="urn:ietf:params:oauth:token-type:refresh_token")
    assert (status, body["error_description"]) == (400, "requested_token_type unsupported")
