"""The keeper's decisions over three simulated minutes, and the SQL OpenBao runs, vs golden files.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import sys
from pathlib import Path

from testkit import golden

sys.path.insert(0, str(Path(__file__).parents[1] / "unit"))
from dyndb_fakebao import Clock, FakeBao  # noqa: E402

from secrets_dyndb import bootstrap  # noqa: E402
from secrets_dyndb.leases import LeaseKeeper, LeaseManager  # noqa: E402


def test_keeper_timeline():
    clock = Clock()
    bao = FakeBao(clock, default_ttl=30, max_ttl=90)
    keeper = LeaseKeeper(LeaseManager(bao, clock=clock), increment=30)
    start, events = clock.now, []
    for _ in range(180):
        clock.now += 1
        action = keeper.tick()
        if action != "wait":
            events.append({"t": int(clock.now - start), "action": action, "user": keeper.current.username,
                           "ttl": keeper.current.ttl})
    golden(__file__, "keeper_timeline.json", events)


def test_role_sql():
    golden(__file__, "role_sql.json", {"creation": bootstrap.CREATION, "revocation": bootstrap.REVOCATION,
                                       "schema": bootstrap.SCHEMA})
