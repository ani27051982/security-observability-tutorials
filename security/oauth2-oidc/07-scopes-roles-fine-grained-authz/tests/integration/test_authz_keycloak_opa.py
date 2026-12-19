"""Integration: Keycloak tokens for four users, OPA in a container, the Python and Java orders APIs.

Author: Animesh Kumar Dubey

alice is a customer (eu), bob and carol are support (eu, us), dave is a supervisor (eu). They sign
in to ``orders-spa``, which adds the ``region`` claim, realm roles, and the scopes it asks for.
"""

import subprocess
import uuid
from pathlib import Path

import httpx
import pytest

from oauth_testkit import OPA_IMAGE, claims_of, serve_java, user_tokens
from testkit import free_port, need, serve_python, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
ALL = "openid orders.read orders.refund"


@pytest.fixture(scope="module")
def opa():
    need("docker")
    name, port = f"oauth2-oidc-opa-{uuid.uuid4().hex[:8]}", free_port()
    sh(["docker", "create", "--name", name, "-p", f"127.0.0.1:{port}:8181", OPA_IMAGE,
        "run", "--server", "--addr=0.0.0.0:8181", "/policy/orders.rego"])
    try:
        sh(["docker", "cp", str(LESSON / "policy"), f"{name}:/policy"])
        sh(["docker", "start", name])
        wait_http(f"http://127.0.0.1:{port}/health", timeout=60)
        yield f"http://127.0.0.1:{port}"
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


@pytest.fixture(scope="module")
def tokens(keycloak):
    out = {u: user_tokens(keycloak, "orders-spa", u, scope=ALL)["access_token"] for u in ("alice", "bob", "carol", "dave")}
    out["dave-read-only"] = user_tokens(keycloak, "orders-spa", "dave", scope="openid orders.read")["access_token"]
    return out


@pytest.fixture(scope="module", params=["python", "java"])
def api(request, keycloak, opa):
    if request.param == "python":
        with serve_python("oauth_authz.api:app", cwd=LESSON / "python",
                          env={"AUTHZ_ISSUER": keycloak.issuer, "OPA_URL": opa}) as base:
            yield base
    else:
        with serve_java(LESSON / "java", f"--app.issuer={keycloak.issuer}", f"--app.opa-url={opa}") as base:
            yield base


def test_keycloak_tokens_carry_roles_region_and_scopes(tokens):
    c = claims_of(tokens["bob"])
    assert "support" in c["realm_access"]["roles"] and c["region"] == ["eu"]
    assert {"orders.read", "orders.refund"} <= set(c["scope"].split()) and c["aud"] == "orders-api"


@pytest.mark.parametrize("user, method, path, status", [
    ("alice", "GET", "/orders/1", 200),          # her own order
    ("alice", "GET", "/orders/3", 403),          # erin's order
    ("alice", "POST", "/orders/1/refund", 403),  # customers do not refund, not even themselves
    ("bob", "GET", "/orders/1", 200),            # support, same region
    ("carol", "GET", "/orders/1", 403),          # support, other region
    ("bob", "POST", "/orders/1/refund", 200),    # 40 <= 100
    ("bob", "POST", "/orders/2/refund", 403),    # 250 > 100
    ("bob", "POST", "/orders/4/refund", 403),    # his own order
    ("dave", "POST", "/orders/2/refund", 200),   # supervisor, any amount
    ("dave-read-only", "POST", "/orders/2/refund", 403),  # the role is there, the app's scope is not
])
def test_decisions_through_the_api(api, tokens, user, method, path, status):
    r = httpx.request(method, api + path, headers={"Authorization": f"Bearer {tokens[user]}"}, timeout=20)
    assert r.status_code == status, r.text


def test_no_token_is_401(api):
    assert httpx.get(api + "/orders/1", timeout=20).status_code == 401
