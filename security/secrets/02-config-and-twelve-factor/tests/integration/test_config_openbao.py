"""Secrets from OpenBao's KV store into the running app, and what `docker inspect` shows for env vs files.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import os
import subprocess
import sys

import hvac
import pytest
from testkit import docker_run, http, need, serve_python, sh

import secrets_testlib as lib


@pytest.fixture(scope="module")
def bao():
    need("docker")
    with lib.openbao() as b:
        yield b


def test_app_reads_its_secrets_from_the_store(bao, lesson, fake):
    client = hvac.Client(url=bao["url"], token=bao["token"])
    client.secrets.kv.v2.create_or_update_secret(path="orders", secret=fake)
    env = {k: v for k, v in os.environ.items() if not k.startswith("ORDERS_")}
    env.update({"ORDERS_BAO_ADDR": bao["url"], "ORDERS_BAO_TOKEN": bao["token"], "ORDERS_DB_HOST": "db.internal"})
    with serve_python("secrets_config12f.app:app", cwd=lesson / "python", env=env) as base:
        status, cfg = http("GET", base + "/config")
    assert status == 200 and cfg["db_host"] == "db.internal" and cfg["db_password"] == "**********"
    out = subprocess.run([sys.executable, "-m", "secrets_config12f"], cwd=lesson / "python", env=env,
                         capture_output=True, text=True, check=True).stdout
    assert out == "db_password: store orders#db_password\npayments_api_key: store orders#payments_api_key\n"
    assert fake["db_password"] not in out


def test_docker_inspect_shows_env_secrets_but_not_file_secrets(tmp_path, fake):
    need("docker")
    with docker_run("busybox:1.37.0", env={"ORDERS_DB_PASSWORD": fake["db_password"]}, cmd=["sleep", "30"]) as c:
        assert fake["db_password"] in sh(["docker", "inspect", c["name"]]).stdout
    secret = tmp_path / "db_password"
    secret.write_text(fake["db_password"])
    secret.chmod(0o444)  # the container's user must read it; on Kubernetes use defaultMode 0400 + fsGroup
    with docker_run("busybox:1.37.0", env={"ORDERS_DB_PASSWORD_FILE": "/run/secrets/db_password"},
                    args=["-v", f"{secret}:/run/secrets/db_password:ro", "--read-only"], cmd=["sleep", "30"]) as c:
        assert fake["db_password"] not in sh(["docker", "inspect", c["name"]]).stdout
        assert sh(["docker", "exec", c["name"], "cat", "/run/secrets/db_password"]).stdout == fake["db_password"]
