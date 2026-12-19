"""Integration: the reporting job gets a token from Keycloak and calls the orders API of lesson 04.

Author: Animesh Kumar Dubey

Three real processes: Keycloak, the orders API (``04-resource-server/python``) and the reporting
job (this lesson). The job's client, ``reporting-job``, has ``orders.read`` as a default scope and
nothing else, so it can read and cannot write, and Keycloak refuses to give it more.
"""

import asyncio
from pathlib import Path

import httpx
import pytest

from oauth_testkit import claims_of, client_secret, serve_java
from oauth_client_credentials.tokens import ClientCredentialsProvider, TokenError
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]
ORDERS_API = LESSON.parent / "04-resource-server" / "python"


@pytest.fixture(scope="module")
def orders_api(keycloak):
    with serve_python("oauth_resource_server.api:app", cwd=ORDERS_API, env={"RS_ISSUER": keycloak.issuer}) as base:
        yield base


@pytest.fixture(scope="module")
def job(keycloak, orders_api):
    env = {"TOKEN_URL": keycloak.token_url, "CLIENT_ID": "reporting-job",
           "CLIENT_SECRET": client_secret("reporting-job"), "ORDERS_URL": orders_api}
    with serve_python("oauth_client_credentials.service:app", cwd=LESSON / "python", env=env) as base:
        yield base


def test_the_job_reads_orders_with_one_token_for_many_calls(job):
    for _ in range(5):
        r = httpx.get(job + "/report", timeout=20)
    body = r.json()
    assert r.status_code == 200 and (body["orders"], body["token_requests"], body["retries"]) == (1, 1, 0)
    assert set(body["scope"].split()) == {"orders.read", "profile", "email"}  # Keycloak's order varies


def test_the_job_cannot_write(job):
    r = httpx.post(job + "/report/annotate", timeout=20)
    assert r.json()["status"] == 403 and "insufficient_scope" in r.json()["detail"]


def test_keycloak_issues_300_second_tokens_for_the_service_account(keycloak):
    p = ClientCredentialsProvider(keycloak.token_url, "reporting-job", client_secret("reporting-job"))
    token = asyncio.run(p.token())
    c = claims_of(token)
    assert p.cached.lifetime == 300 and c["exp"] - c["iat"] == 300
    assert c["azp"] == "reporting-job" and c["preferred_username"] == "service-account-reporting-job"
    assert "orders-api" in c["aud"]


def test_asking_for_more_scope_or_with_a_wrong_secret_is_refused(keycloak):
    greedy = ClientCredentialsProvider(keycloak.token_url, "reporting-job", client_secret("reporting-job"),
                                       scope="orders.read orders.write")
    with pytest.raises(TokenError) as e:
        asyncio.run(greedy.token())
    assert (e.value.error, e.value.description) == ("invalid_scope", "Invalid scopes: orders.read orders.write")
    wrong = ClientCredentialsProvider(keycloak.token_url, "reporting-job", "wrong-secret")
    with pytest.raises(TokenError) as e:
        asyncio.run(wrong.token())
    assert (e.value.status, e.value.error) == (401, "unauthorized_client")


def test_java_job_reads_through_spring_oauth2_client(keycloak, orders_api):
    args = [f"--app.token-url={keycloak.token_url}", f"--app.orders-url={orders_api}"]
    with serve_java(LESSON / "java", *args) as job_java:
        for _ in range(3):
            r = httpx.get(job_java + "/report", timeout=20)
    assert r.status_code == 200 and r.json()["orders"] == 1 and r.json()["tokenRequests"] == 1
