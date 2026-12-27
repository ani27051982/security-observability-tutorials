"""Unit tests for the lease keeper, the OpenBao bootstrap and the app, against a fake OpenBao and clock.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from hvac.exceptions import InternalServerError, InvalidRequest

sys.path.insert(0, str(Path(__file__).parent))
from dyndb_fakebao import Clock, FakeBao  # noqa: E402

from secrets_dyndb import app as app_mod  # noqa: E402
from secrets_dyndb import bootstrap  # noqa: E402
from secrets_dyndb.leases import Credentials, LeaseKeeper, LeaseManager, NoLiveCredentials  # noqa: E402


@pytest.fixture()
def clock():
    return Clock()


@pytest.fixture()
def bao(clock):
    return FakeBao(clock)


def test_credentials_hide_the_password_except_in_the_dsn(bao, clock):
    c = LeaseManager(bao, clock=clock).issue()
    assert c.password not in repr(c)
    assert c.dsn("db", 5432, "orders") == f"host=db port=5432 dbname=orders user={c.username} password={c.password}"
    assert c.expires_at() == clock.now + 30


def test_manager_logs_users_never_passwords(bao, clock, caplog):
    caplog.set_level(logging.INFO, logger="orders.leases")
    mgr = LeaseManager(bao, clock=clock)
    c = mgr.issue()
    mgr.revoke(mgr.renew(c, 30))
    assert "issued database user v-token-orders-app-1 for 30s" in caplog.text
    assert "renewed v-token-orders-app-1: asked 30s, got 30s" in caplog.text
    assert c.password not in caplog.text and bao.leases[c.lease_id]["revoked"]


def test_keeper_renews_at_two_thirds_then_rotates_at_max_ttl(bao, clock):
    rotated = []
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30, on_rotate=rotated.append)
    timeline = []
    for _ in range(12):
        clock.now += 10
        timeline.append(keeper.tick())
    # issue at t=0 (ttl 30); renew at 20, 40, 60 (capped at max 90: only 30 left); rotate at 84+
    assert timeline[:2] == ["wait", "renewed"]
    assert "renewed-capped" in timeline and "rotated" in timeline
    assert keeper.rotations == len(rotated) >= 1
    first = "database/creds/orders-app/1"
    assert bao.leases[first]["revoked"]  # the old user is revoked right after the switch
    assert keeper.current.username != "v-token-orders-app-1"


def test_rotation_happens_before_the_old_user_expires(bao, clock):
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)
    while keeper.rotations == 0:
        old = keeper.current
        clock.now += 1
        keeper.tick()
    assert clock.now < old.expires_at()  # switched with 20% of the last TTL to spare


def run(keeper, clock, seconds, bao=None, up_at=None):
    """One tick per simulated second; returns the actions, with failed ticks as "failed"."""
    actions = []
    for _ in range(seconds):
        clock.now += 1
        if up_at is not None and clock.now >= up_at:
            bao.down = False
        try:
            actions.append(keeper.tick())
        except Exception:
            actions.append("failed")
    return actions


def calls(bao, kind):
    return [args for name, args in bao.calls if name == kind]


def test_outage_longer_than_the_lease_ends_with_a_new_user(bao, clock):
    rotated = []
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30, on_rotate=rotated.append)
    start, first = clock.now, keeper.current
    bao.down = True
    actions = run(keeper, clock, 60)
    assert set(actions) == {"wait", "failed"} and keeper.current == first
    assert calls(bao, "renew") and max(calls(bao, "renew")) < start + 30  # renewing stops when the lease is dead
    assert start + 30 in calls(bao, "issue")  # from that second on it asks for a new user
    with pytest.raises(NoLiveCredentials, match="v-token-orders-app-1"):
        keeper.live()  # nobody logs in with the dead user
    bao.down = False
    actions = [a for a in run(keeper, clock, 60) if a != "wait"]
    assert actions[0] == "reissued" and "failed" not in actions
    assert keeper.live().username == "v-token-orders-app-2" and rotated[0].username == "v-token-orders-app-2"
    assert keeper.rotations == 1 and len(bao.leases) == 2  # one new user, not one per retry


def test_outage_shorter_than_the_lease_keeps_the_user(bao, clock):
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)
    bao.down = True
    actions = run(keeper, clock, 40, bao, up_at=clock.now + 25)  # renewal due at 20 s, lease good until 30 s
    assert "failed" in actions and "renewed" in actions and "reissued" not in actions
    assert keeper.live().username == "v-token-orders-app-1" and len(bao.leases) == 1


def test_lease_revoked_by_somebody_else_is_replaced_at_the_next_renewal(bao, clock):
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)
    bao.sys.revoke_lease(lease_id=keeper.current.lease_id)
    assert [a for a in run(keeper, clock, 21) if a != "wait"] == ["reissued"]
    assert keeper.live().username == "v-token-orders-app-2" and keeper.renewals == 0


def test_refused_renewal_keeps_the_live_user_until_a_new_one_is_in_hand(bao, clock):
    """With Postgres down OpenBao answers a renewal with 400 too, and cannot create a user either."""
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)
    generate, renew = bao.secrets.database.generate_credentials, bao.sys.renew_lease

    def refuse(**kw):
        raise InvalidRequest("failed to renew entry: failed to connect to orders-db")

    def fail(**kw):
        raise InternalServerError("unable to start transaction")

    bao.sys.renew_lease, bao.secrets.database.generate_credentials = refuse, fail
    assert "failed" in run(keeper, clock, 24)
    assert keeper.live().username == "v-token-orders-app-1"
    bao.sys.renew_lease, bao.secrets.database.generate_credentials = renew, generate
    assert [a for a in run(keeper, clock, 6) if a != "wait"] == ["renewed"]  # Postgres is back in time: same user


def test_a_failed_revoke_does_not_undo_the_switch(bao, clock, caplog):
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)

    def fail(**kw):
        raise ConnectionError("openbao unreachable")

    bao.sys.revoke_lease = fail
    actions = [a for a in run(keeper, clock, 100) if a != "wait"]
    assert actions[-1] == "rotated" and keeper.live().username == "v-token-orders-app-2"
    assert "could not revoke v-token-orders-app-1" in caplog.text


def test_retries_slow_down_and_many_apps_do_not_retry_together(bao, clock):
    keepers = [LeaseKeeper(LeaseManager(bao, clock=clock), increment=30) for _ in range(200)]
    bao.down = True
    bao.calls.clear()
    per_keeper = [0] * len(keepers)
    for _ in range(300):
        clock.now += 1
        for i, keeper in enumerate(keepers):
            try:
                keeper.tick()
            except ConnectionError:
                per_keeper[i] += 1
    # 280 s of outage after the first failure: 1 try per second would be 280, a fixed 30 s would be about 10
    assert 12 <= min(per_keeper) and max(per_keeper) <= 28
    seconds = [t for _, t in bao.calls if t > clock.now - 30]  # each keeper retries at least once in here
    assert max(seconds.count(t) for t in set(seconds)) < 60  # not all 200 in the same second


def test_keeper_thread_runs_and_stop_revokes(bao, clock):
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)
    keeper.start(interval=0.01)
    clock.now += 25
    import time

    deadline = time.monotonic() + 5
    while keeper.renewals == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    keeper.stop(revoke=True)
    assert keeper.renewals >= 1 and bao.leases[keeper.current.lease_id]["revoked"]
    keeper2 = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)
    keeper2.stop(revoke=False)
    assert not bao.leases[keeper2.current.lease_id]["revoked"]


def test_keeper_thread_survives_errors(bao, clock, caplog):
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)

    def boom(*a, **k):
        raise ConnectionError("openbao unreachable")

    bao.sys.renew_lease = boom
    clock.now += 25
    keeper.start(interval=0.01)
    import time

    time.sleep(0.1)
    keeper.stop(revoke=False)
    assert "lease keeper step failed" in caplog.text


def test_bootstrap_configures_engine_role_and_rotates_root(bao):
    cfg = bootstrap.EngineConfig(db_url="postgresql://{{username}}:{{password}}@orders-db:5432/orders",
                                 admin_user="postgres", admin_password="admin-from-test", default_ttl="4s", max_ttl="12s")
    bootstrap.configure(bao, cfg)
    names = [c[0] for c in bao.calls]
    assert names == ["enable", "configure", "create_role", "rotate_root"]
    role = bao.calls[2][1]
    assert role["default_ttl"] == "4s" and role["max_ttl"] == "12s"
    assert "VALID UNTIL '{{expiration}}'" in role["creation_statements"][0]
    assert role["revocation_statements"][0].startswith("SELECT pg_terminate_backend")
    bao.calls.clear()
    bootstrap.configure(bao, cfg, rotate_root=False)  # engine already mounted: not enabled twice
    assert [c[0] for c in bao.calls] == ["configure", "create_role"]


class FakeConn:
    def __init__(self, user):
        self.user = user

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params):
        assert "%s" in sql and params == ("book",)
        return self

    def fetchone(self):
        return (1, self.user)


def test_app_uses_the_current_user_and_revokes_on_shutdown(bao, clock):
    keepers = []

    def factory():
        keepers.append(LeaseKeeper(LeaseManager(bao, clock=clock), increment=30))
        return keepers[-1]

    app = app_mod.create_app(factory, connector=lambda k, h, p, d: FakeConn(k.current.username))
    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.post("/orders", params={"item": "book"}).json() == {"id": 1, "created_by": "v-token-orders-app-1"}
        info = client.get("/db-user").json()
        assert info == {"username": "v-token-orders-app-1", "ttl": 30, "renewals": 0, "rotations": 0}
    assert bao.leases[keepers[0].current.lease_id]["revoked"]


def test_default_keeper_and_connect_read_the_environment(monkeypatch, bao):
    import hvac
    import psycopg

    monkeypatch.setenv("ORDERS_BAO_ADDR", "http://127.0.0.1:1")
    monkeypatch.setenv("ORDERS_BAO_TOKEN", "t")
    monkeypatch.setenv("ORDERS_LEASE_INCREMENT", "45")
    monkeypatch.setattr(hvac, "Client", lambda url, token: bao)
    seen = {}
    monkeypatch.setattr(psycopg, "connect", lambda dsn, connect_timeout: seen.setdefault("dsn", dsn))
    with TestClient(app_mod.create_app()) as client:
        keeper = client.app.state.keeper
        assert keeper.increment == 45
        app_mod.connect(keeper, "db", 5432, "orders")
        assert seen.pop("dsn").startswith("host=db port=5432 dbname=orders user=v-token-orders-app-1 password=")
        keeper.manager.clock = lambda: keeper.current.expires_at()
        with pytest.raises(NoLiveCredentials):
            app_mod.connect(keeper, "db", 5432, "orders")
    assert not seen  # the dead user never reached Postgres


def test_credentials_are_immutable():
    c = Credentials("u", "p", "l", 1, 0.0)
    with pytest.raises(AttributeError):
        c.username = "x"
