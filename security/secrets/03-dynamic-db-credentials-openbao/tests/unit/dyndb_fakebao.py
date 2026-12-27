"""A stand-in for hvac.Client and the clock: enough of OpenBao's lease rules to test the keeper offline.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import secrets
from types import SimpleNamespace

from hvac.exceptions import InvalidRequest


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class FakeBao:
    """Leases with default_ttl and a hard max_ttl from creation, like the real engine."""

    def __init__(self, clock: Clock, default_ttl: int = 30, max_ttl: int = 90):
        self.clock, self.default_ttl, self.max_ttl = clock, default_ttl, max_ttl
        self.leases: dict[str, dict] = {}
        self.calls: list[tuple] = []
        self.mounts = {"secret/": {}}
        self.down = False  # True: every call fails like an unreachable server
        self.secrets = SimpleNamespace(database=SimpleNamespace(
            generate_credentials=self.generate, configure=self.record("configure"),
            create_role=self.record("create_role"), rotate_root_credentials=self.record("rotate_root")))
        self.sys = SimpleNamespace(renew_lease=self.renew, revoke_lease=self.revoke,
                                   list_mounted_secrets_engines=lambda: {"data": self.mounts},
                                   enable_secrets_engine=self.enable)

    def record(self, name):
        def call(**kw):
            self.calls.append((name, kw))
        return call

    def enable(self, kind, path):
        self.calls.append(("enable", {"kind": kind, "path": path}))
        self.mounts[f"{path}/"] = {}

    def answer(self, call):
        self.calls.append((call, self.clock()))
        if self.down:
            raise ConnectionError("openbao unreachable")

    def generate(self, name, mount_point):
        self.answer("issue")
        n = len(self.leases) + 1
        lease = f"{mount_point}/creds/{name}/{n}"
        self.leases[lease] = {"created": self.clock(), "user": f"v-token-{name}-{n}", "revoked": False,
                              "expires": self.clock() + self.default_ttl}
        return {"lease_id": lease, "lease_duration": self.default_ttl,
                "data": {"username": self.leases[lease]["user"], "password": "pw-" + secrets.token_hex(8)}}

    def renew(self, lease_id, increment):
        self.answer("renew")
        lease = self.leases[lease_id]
        if lease["revoked"] or self.clock() >= lease["expires"]:
            raise InvalidRequest("lease not found")  # word for word what OpenBao 2.7.4 answers
        remaining_to_max = lease["created"] + self.max_ttl - self.clock()
        ttl = int(min(increment, remaining_to_max))
        lease["expires"] = self.clock() + ttl
        return {"lease_id": lease_id, "lease_duration": ttl}

    def revoke(self, lease_id):
        self.answer("revoke")
        self.leases[lease_id]["revoked"] = True
