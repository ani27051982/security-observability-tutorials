"""Containers the secrets lessons' integration tests share: OpenBao in dev mode, Postgres, a network.

Author: Animesh Kumar Dubey

Test infrastructure only (coverage skips ``_lib``). Every container and network is named with the
``secobs-secrets-`` prefix and removed when the ``with`` block ends.
"""

from __future__ import annotations

import contextlib
import time
import uuid
from typing import Iterator

from testkit import docker_logs, docker_run, sh, wait_http

OPENBAO_IMAGE = "openbao/openbao:2.7.4"
POSTGRES_IMAGE = "postgres:18.1"
# Dev mode only: in-memory storage, unsealed, this fixed root token. Obviously not a secret.
DEV_ROOT_TOKEN = "dev-only-not-a-secret"
# The Postgres superuser password inside a throwaway test container; OpenBao uses it to create users.
PG_ADMIN_PASSWORD = "dev-only-postgres-admin"


def _name(kind: str) -> str:
    return f"secobs-secrets-{kind}-{uuid.uuid4().hex[:6]}"


@contextlib.contextmanager
def network() -> Iterator[str]:
    name = _name("net")
    sh(["docker", "network", "create", name])
    try:
        yield name
    finally:
        sh(["docker", "network", "rm", name], check=False)


@contextlib.contextmanager
def openbao(net: str | None = None) -> Iterator[dict]:
    """OpenBao ``server -dev`` on a random localhost port; yields {"url", "token", "name"}."""
    args = ["--cap-add", "IPC_LOCK"] + (["--network", net, "--network-alias", "openbao"] if net else [])
    env = {"BAO_DEV_ROOT_TOKEN_ID": DEV_ROOT_TOKEN, "BAO_DEV_LISTEN_ADDRESS": "0.0.0.0:8200"}
    with docker_run(OPENBAO_IMAGE, port=8200, env=env, args=args, name=_name("openbao")) as c:
        url = f"http://127.0.0.1:{c['port']}"
        try:
            wait_http(url + "/v1/sys/health", timeout=90)
        except AssertionError:
            raise AssertionError(docker_logs(c["name"]))
        yield {"url": url, "token": DEV_ROOT_TOKEN, "name": c["name"]}


@contextlib.contextmanager
def postgres(net: str | None = None) -> Iterator[dict]:
    """Postgres on a random localhost port (alias ``orders-db`` on ``net``); yields {"host", "port", "name"}."""
    args = ["--network", net, "--network-alias", "orders-db"] if net else []
    env = {"POSTGRES_PASSWORD": PG_ADMIN_PASSWORD, "POSTGRES_DB": "orders"}
    with docker_run(POSTGRES_IMAGE, port=5432, env=env, args=args, name=_name("pg")) as c:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            ready = sh(["docker", "exec", c["name"], "pg_isready", "-U", "postgres", "-d", "orders", "-h", "127.0.0.1"],
                       check=False)
            if ready.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise AssertionError(docker_logs(c["name"]))
        yield {"host": "127.0.0.1", "port": c["port"], "name": c["name"]}
