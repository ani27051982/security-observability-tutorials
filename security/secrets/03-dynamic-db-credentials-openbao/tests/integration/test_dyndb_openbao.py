"""OpenBao issues real Postgres users; they expire, renewals are capped, revocation ends open sessions.

Author: Animesh Kumar Dubey

One OpenBao and one Postgres for the module, on a private Docker network (OpenBao reaches Postgres as
``orders-db``; the tests reach both on localhost ports). The role's TTLs are seconds, not hours, so
expiry and rotation happen while you watch: default_ttl 4s, max_ttl 12s.
"""

from __future__ import annotations

import os
import time

import hvac
import psycopg
import pytest
import requests
from testkit import http, need, serve_python, sh

import secrets_testlib as lib
from secrets_dyndb import bootstrap
from secrets_dyndb.leases import LeaseKeeper, LeaseManager, LeaseRefused, NoLiveCredentials


def psql(pg, sql: str) -> str:
    """As the superuser over the container's local socket (trust auth), which rotate_root does not affect."""
    return sh(["docker", "exec", pg["name"], "psql", "-U", "postgres", "-d", "orders", "-At", "-c", sql]).stdout.strip()


@pytest.fixture(scope="module")
def stack():
    need("docker")
    with lib.network() as net, lib.postgres(net) as pg, lib.openbao(net) as bao:
        psql(pg, bootstrap.SCHEMA)
        client = hvac.Client(url=bao["url"], token=bao["token"])
        bootstrap.configure(client, bootstrap.EngineConfig(
            db_url="postgresql://{{username}}:{{password}}@orders-db:5432/orders?sslmode=disable",
            admin_user="postgres", admin_password=lib.PG_ADMIN_PASSWORD, default_ttl="4s", max_ttl="12s"))
        yield {"pg": pg, "bao": bao, "client": client}


def connect(stack, creds):
    return psycopg.connect(creds.dsn("127.0.0.1", stack["pg"]["port"], "orders"), connect_timeout=5, autocommit=True)


def role_exists(stack, name) -> bool:
    return psql(stack["pg"], f"SELECT count(*) FROM pg_roles WHERE rolname = '{name}'") == "1"


def wait_until(predicate, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.5)
    return False


def test_root_password_is_rotated_away(stack):
    with pytest.raises(psycopg.OperationalError, match="password authentication failed"):
        psycopg.connect(f"host=127.0.0.1 port={stack['pg']['port']} dbname=orders user=postgres "
                        f"password={lib.PG_ADMIN_PASSWORD}", connect_timeout=5)


def test_issued_user_is_a_real_short_lived_role(stack):
    creds = LeaseManager(stack["client"]).issue()
    assert creds.username.startswith("v-") and creds.ttl == 4 and creds.password not in repr(creds)
    with connect(stack, creds) as conn:
        assert conn.execute("INSERT INTO orders (item, created_by) VALUES ('book', current_user) "
                            "RETURNING created_by").fetchone()[0] == creds.username
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM orders")  # SELECT and INSERT only
    assert psql(stack["pg"], f"SELECT rolvaliduntil IS NOT NULL FROM pg_roles WHERE rolname = '{creds.username}'") == "t"


def test_credential_expires_without_renewal(stack):
    creds = LeaseManager(stack["client"]).issue()
    connect(stack, creds).close()
    assert wait_until(lambda: not role_exists(stack, creds.username)), "OpenBao did not revoke the expired user"
    with pytest.raises(psycopg.OperationalError):
        connect(stack, creds)


def test_renewal_extends_until_max_ttl_then_is_capped(stack):
    mgr = LeaseManager(stack["client"])
    creds = mgr.issue()
    time.sleep(2)
    renewed = mgr.renew(creds, 4)
    assert renewed.ttl == 4  # 2s used + 4s is inside max_ttl 12s
    time.sleep(2)
    capped = mgr.renew(renewed, 30)
    assert 0 < capped.ttl <= 8  # never past 12s from creation, whatever we ask
    mgr.revoke(capped)


def test_revoke_ends_open_sessions_and_drops_the_role(stack):
    mgr = LeaseManager(stack["client"])
    creds = mgr.issue()
    conn = connect(stack, creds)
    conn.execute("SELECT 1")
    mgr.revoke(creds)
    with pytest.raises(psycopg.OperationalError):
        conn.execute("SELECT 1")  # pg_terminate_backend in the revocation statements
    assert not role_exists(stack, creds.username)


def test_keeper_rotates_before_expiry(stack):
    keeper = LeaseKeeper(LeaseManager(stack["client"]), increment=4)
    first = keeper.current.username
    seen = []
    deadline = time.monotonic() + 16
    while time.monotonic() < deadline:
        keeper.tick()
        with connect(stack, keeper.current) as conn:  # must work at every moment
            seen.append(conn.execute("SELECT current_user").fetchone()[0])
        time.sleep(0.5)
    assert keeper.renewals >= 1 and keeper.rotations >= 1
    assert seen[0] == first and len(set(seen)) >= 2
    assert not role_exists(stack, first)  # the old user was revoked at rotation
    keeper.stop(revoke=True)
    assert not role_exists(stack, keeper.current.username)


def test_keeper_gets_a_new_user_after_an_outage_longer_than_the_lease(stack):
    client = hvac.Client(url=stack["bao"]["url"], token=stack["bao"]["token"], timeout=1)
    keeper = LeaseKeeper(LeaseManager(client), increment=4, max_backoff=2)
    first, open_conn = keeper.current, connect(stack, keeper.current)

    def tick():
        try:
            return keeper.tick()
        except requests.exceptions.RequestException:
            return "unreachable"

    sh(["docker", "pause", stack["bao"]["name"]])
    try:
        assert wait_until(lambda: tick() == "unreachable")
        assert keeper.current == first  # unreachable does not mean gone: keep the user, keep trying
        assert wait_until(lambda: tick() == "unreachable" and time.monotonic() > first.expires_at() + 1)
        with pytest.raises(NoLiveCredentials):
            keeper.live()
    finally:
        sh(["docker", "unpause", stack["bao"]["name"]])
    assert wait_until(lambda: tick() == "reissued", timeout=10)
    with connect(stack, keeper.live()) as conn:
        assert conn.execute("SELECT current_user").fetchone()[0] == keeper.current.username != first.username
    assert wait_until(lambda: not role_exists(stack, first.username))
    with pytest.raises(psycopg.OperationalError):
        open_conn.execute("SELECT 1")  # the dead user's open session was terminated, as at a normal rotation
    keeper.stop(revoke=True)


def test_keeper_replaces_a_lease_that_an_operator_revoked(stack):
    keeper = LeaseKeeper(LeaseManager(stack["client"]), increment=4)
    first = keeper.current
    stack["client"].sys.revoke_lease(lease_id=first.lease_id)
    with pytest.raises(LeaseRefused, match="lease not found"):
        keeper.manager.renew(first, 4)
    assert wait_until(lambda: keeper.tick() == "reissued", timeout=5)
    connect(stack, keeper.live()).close()
    keeper.stop(revoke=True)


def test_app_serves_through_rotations_and_revokes_on_shutdown(stack, lesson):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ORDERS_")}
    env.update({"ORDERS_BAO_ADDR": stack["bao"]["url"], "ORDERS_BAO_TOKEN": stack["bao"]["token"],
                "ORDERS_DB_PORT": str(stack["pg"]["port"]), "ORDERS_LEASE_INCREMENT": "4"})
    users = set()
    with serve_python("secrets_dyndb.app:app", cwd=lesson / "python", env=env) as base:
        deadline = time.monotonic() + 16
        while time.monotonic() < deadline:
            status, body = http("POST", base + "/orders?item=book")
            assert status == 200, body
            users.add(body["created_by"])
            time.sleep(0.5)
        status, info = http("GET", base + "/db-user")
    assert len(users) >= 2 and info["rotations"] >= 1
    assert wait_until(lambda: not role_exists(stack, info["username"]), timeout=10)
