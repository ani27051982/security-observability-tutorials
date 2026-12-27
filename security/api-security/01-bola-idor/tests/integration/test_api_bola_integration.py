"""Integration: the attack over real HTTP against both apps, and Postgres row-level security.

Author: Animesh Kumar Dubey

* the Python and Java apps run as processes; alice walks invoice ids with her own token;
* ``postgres:18.7-alpine`` with ``sql/rls.sql``: the "forgotten WHERE clause" query
  (``SELECT * FROM invoices WHERE id = 1002``) returns nothing for alice's session because the
  policy adds the owner condition inside the database. Without RLS (as the table owner) it leaks.
"""

import time
import uuid
from pathlib import Path

import pytest
from testkit import docker_run, http, serve_python, sh

from apisec_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]
PG_IMAGE = "postgres:18.7-alpine"


@pytest.fixture(scope="module", params=["python", "java"])
def app(request):
    if request.param == "python":
        with serve_python("api_bola.api:app", cwd=lesson_python(__file__)) as base:
            yield base
    else:
        with serve_java(LESSON) as base:
            yield base


def test_enumeration_over_http(app):
    _, login = http("POST", f"{app}/login", {"user": "alice"})
    auth = {"Authorization": f"Bearer {login['token']}"}
    leaked = [i for i in range(1000, 1040) if http("GET", f"{app}/vulnerable/invoices/{i}", headers=auth)[0] == 200
              and http("GET", f"{app}/vulnerable/invoices/{i}", headers=auth)[1]["owner_id"] != 1]
    blocked = [i for i in range(1000, 1040) if http("GET", f"{app}/fixed/invoices/{i}", headers=auth)[0] == 200
               and http("GET", f"{app}/fixed/invoices/{i}", headers=auth)[1]["owner_id"] != 1]
    assert len(leaked) == 15 and blocked == []


@pytest.fixture(scope="module")
def postgres():
    name = f"secobs-apisec-pg-{uuid.uuid4().hex[:6]}"
    with docker_run(PG_IMAGE, name=name, env={"POSTGRES_PASSWORD": "dev-only-not-a-secret"}):
        deadline = time.monotonic() + 90
        while sh(["docker", "exec", name, "pg_isready", "-U", "postgres"], check=False).returncode != 0:
            assert time.monotonic() < deadline, "postgres did not start"
            time.sleep(1)
        time.sleep(2)  # the entrypoint restarts the server once after initdb
        sh(["docker", "exec", "-i", name, "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres"],
           input=(LESSON / "sql" / "rls.sql").read_text())
        yield name


def psql(container, sql):
    return sh(["docker", "exec", "-i", container, "psql", "-At", "-v", "ON_ERROR_STOP=1", "-U", "postgres"],
              input=sql).stdout.strip()


def as_alice(container, query):
    """Run one statement the way the app would: app role, owner id set for this transaction only."""
    out = psql(container, f"BEGIN; SET LOCAL ROLE app_user; SET LOCAL app.user_id = '1'; {query}; COMMIT;")
    return [line for line in out.splitlines() if line not in ("BEGIN", "SET", "COMMIT")]


def test_row_level_security_catches_the_forgotten_owner_check(postgres):
    bobs = psql(postgres, "SELECT id FROM invoices WHERE owner_id = 2 ORDER BY id LIMIT 1")
    forgotten_where = f"SELECT owner_id FROM invoices WHERE id = {bobs}"
    assert psql(postgres, forgotten_where) == "2"           # as the table owner (no RLS): it leaks
    assert as_alice(postgres, forgotten_where) == []         # as the app role: no row
    assert as_alice(postgres, "SELECT count(*) FROM invoices") == ["15"]
    assert as_alice(postgres, f"UPDATE invoices SET amount_cents = 0 WHERE id = {bobs}") == ["UPDATE 0"]


def test_row_level_security_without_a_user_shows_nothing(postgres):
    """After a SET LOCAL transaction ends the setting is '' on that connection, not NULL."""
    count = "SELECT count(*) FROM invoices"
    out = psql(postgres, f"BEGIN; SET LOCAL app.user_id = '1'; COMMIT; BEGIN; SET LOCAL ROLE app_user; {count}; COMMIT;")
    assert out.splitlines()[-2] == "0"
