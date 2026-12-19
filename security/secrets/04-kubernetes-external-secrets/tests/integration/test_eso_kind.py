"""External Secrets Operator on a kind cluster: OpenBao -> ExternalSecret -> Secret -> files and env in a pod.

Author: Animesh Kumar Dubey

Runs in CI only (kind needs a Docker host that can run privileged nodes): the workflow creates the
cluster with helm/kind-action; this test installs ESO from its pinned Helm chart, deploys OpenBao in
dev mode, configures Kubernetes auth, and checks the sync, the rotation and the ownership. Values are
generated here and written to OpenBao from stdin, so they never appear in a command line.
"""

from __future__ import annotations

import base64
import json
import secrets
import time

import pytest
from testkit import kubectl, need, require_cluster, rollout, sh, wait_for

ESO_CHART_VERSION = "2.15.0"
NS = "orders"


def fresh():
    return {"db_password": "pw-" + secrets.token_urlsafe(16), "payments_api_key": "pk-" + secrets.token_hex(16)}


def put(values):
    kubectl("exec", "-i", "-n", NS, "deploy/openbao", "--", "env", "BAO_TOKEN=dev-only-not-a-secret",
            "bao", "kv", "put", "-mount=secret", "orders", "-", input=json.dumps(values))


def secret_data(name="orders-db"):
    data = json.loads(kubectl("get", "secret", "-n", NS, name, "-o", "json").stdout)["data"]
    return {k: base64.b64decode(v).decode() for k, v in data.items()}


def eventually(fn, timeout, what):
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            last = fn()
            if last:
                return last
        except AssertionError as e:
            last = e
        time.sleep(3)
    raise AssertionError(f"{what} not true after {timeout}s (last: {last})")


@pytest.fixture(scope="module")
def cluster(lesson):
    require_cluster()
    need("helm")
    sh(["helm", "upgrade", "--install", "external-secrets", "external-secrets", "--repo",
        "https://charts.external-secrets.io", "--version", ESO_CHART_VERSION, "--namespace", "external-secrets",
        "--create-namespace", "--set", "installCRDs=true", "--wait", "--timeout", "6m"], timeout=480)
    k8s = lesson / "k8s"
    kubectl("apply", "-f", str(k8s / "00-namespace.yaml"), "-f", str(k8s / "10-openbao.yaml"))
    rollout(NS, "deploy/openbao")
    kubectl("exec", "-i", "-n", NS, "deploy/openbao", "--", "sh", "-s", input=(k8s / "configure-openbao.sh").read_text())
    first = fresh()
    put(first)
    kubectl("apply", "-f", str(k8s / "20-external-secrets.yaml"))
    wait_for(NS, "secretstore/openbao", "condition=Ready", timeout="120s")
    wait_for(NS, "externalsecret/orders-db", "condition=Ready", timeout="120s")
    kubectl("apply", "-f", str(k8s / "30-app.yaml"))
    rollout(NS, "deploy/orders-app")
    yield first
    kubectl("delete", "namespace", NS, "--wait=false", check=False)
    kubectl("delete", "clusterrolebinding", "orders-openbao-tokenreview", check=False)


def in_app(*cmd: str) -> str:
    return kubectl("exec", "-n", NS, "deploy/orders-app", "--", *cmd).stdout


def test_secret_is_synced_from_openbao_and_owned_by_the_externalsecret(cluster):
    assert secret_data() == cluster
    sec = json.loads(kubectl("get", "secret", "-n", NS, "orders-db", "-o", "json").stdout)
    owner = sec["metadata"]["ownerReferences"][0]
    assert owner["kind"] == "ExternalSecret" and owner["name"] == "orders-db"
    assert in_app("cat", "/etc/orders/db_password") == cluster["db_password"]
    assert in_app("printenv", "DB_PASSWORD").strip() == cluster["db_password"]
    mode = in_app("stat", "-L", "-c", "%a", "/etc/orders/db_password").strip()
    assert mode == "440"


def test_rotation_reaches_the_file_but_not_the_env_var(cluster):
    second = fresh()
    put(second)
    eventually(lambda: secret_data() == second, 90, "the Secret has the new values (refreshInterval 10s)")
    eventually(lambda: in_app("cat", "/etc/orders/db_password") == second["db_password"], 180,
               "the kubelet updated the mounted file")
    assert in_app("printenv", "DB_PASSWORD").strip() == cluster["db_password"]  # env: frozen at pod start
    assert in_app("readlink", "/etc/orders/..data").strip().startswith("..")  # the AtomicWriter layout


def test_a_token_for_another_service_account_is_refused(cluster):
    kubectl("create", "serviceaccount", "-n", NS, "intruder")
    token = kubectl("create", "token", "-n", NS, "intruder", "--audience", "openbao").stdout.strip()
    out = kubectl("exec", "-i", "-n", NS, "deploy/openbao", "--", "sh", "-c",
                  "bao write -format=json auth/kubernetes/login role=orders jwt=\"$(cat)\" 2>&1 || true",
                  input=token).stdout
    assert "permission denied" in out or "not authorized" in out or "invalid" in out


def test_deleting_the_externalsecret_deletes_the_secret(cluster):
    kubectl("delete", "externalsecret", "-n", NS, "orders-db", "--wait=true")
    eventually(lambda: kubectl("get", "secret", "-n", NS, "orders-db", check=False).returncode != 0, 60,
               "garbage collection removed the owned Secret")
