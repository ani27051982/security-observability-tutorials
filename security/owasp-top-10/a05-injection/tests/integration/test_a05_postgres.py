"""SQL injection against a real PostgreSQL 18 (``postgres:18.7-alpine``) through both live uvicorn apps.

Author: Animesh Kumar Dubey

* the five attacks give the same answers as the recorded SQLite matrix;
* a time-based blind probe (``pg_sleep(2)`` inside the category string) makes the vulnerable
  request take at least 2 s and leaves the fixed one fast: the attacker can read the database
  one yes/no question at a time even when nothing is returned.
"""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path

import httpx
import owasp_a05_attacks as attacks
import psycopg
import pytest
from testkit import docker_logs, docker_run, serve_python

LESSON = Path(__file__).resolve().parents[2]
GOLDEN = LESSON / "tests/regression/golden/attack_matrix.json"
APPS = {"vulnerable": "owasp_a05_vuln.app:app", "fixed": "owasp_a05_fixed.app:app"}


@pytest.fixture(scope="module")
def postgres():
    password = "dev-only-not-a-secret"
    with docker_run("postgres:18.7-alpine", port=5432, name=f"owasp-a05-pg-{secrets.token_hex(3)}",
                    env={"POSTGRES_PASSWORD": password, "POSTGRES_USER": "shop", "POSTGRES_DB": "shop"}) as c:
        url = f"postgresql://shop:{password}@127.0.0.1:{c['port']}/shop"
        deadline = time.monotonic() + 90
        while True:
            try:
                psycopg.connect(url, connect_timeout=3).close()
                break
            except psycopg.OperationalError:
                if time.monotonic() > deadline:
                    raise AssertionError("PostgreSQL did not start:\n" + docker_logs(c["name"]))
                time.sleep(1)
        yield url


@pytest.mark.parametrize("kind", APPS)
def test_attack_matrix_on_postgres(postgres, kind):
    with serve_python(APPS[kind], cwd=LESSON / kind / "python", env={"OWASP_A05_DATABASE_URL": postgres}) as base, \
            httpx.Client(base_url=base, timeout=30, trust_env=False) as client:
        result = attacks.run_all(client, {})
        slow = attacks.time_based_blind(client)
    expected = json.loads(GOLDEN.read_text())[kind]
    assert {k: v["succeeded"] for k, v in result.items()} == {k: v["succeeded"] for k, v in expected.items()}
    assert result["sqli_union"]["leaked_users"] == expected["sqli_union"]["leaked_users"]
    if kind == "vulnerable":
        assert slow >= 2.0, f"pg_sleep(2) should have run inside the query, took {slow:.2f}s"
    else:
        assert slow < 1.5, f"the fixed query treats the payload as a category name, took {slow:.2f}s"
