"""Issue, renew, rotate and revoke dynamic database credentials.

Author: Animesh Kumar Dubey

A lease has a TTL (``default_ttl``) and can be renewed up to ``max_ttl`` from its creation. The keeper
renews at two thirds of the remaining TTL. When OpenBao grants less than was asked for, the lease
has hit ``max_ttl`` and cannot be extended: the keeper asks for a *new* user before the old one
expires and tells the app to switch (``on_rotate``). On shutdown it revokes the lease, so the user
disappears immediately instead of at expiry.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

log = logging.getLogger("orders.leases")


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str = field(repr=False)
    lease_id: str
    ttl: int  # seconds granted at issue or last renewal
    obtained_at: float  # monotonic clock

    def expires_at(self) -> float:
        return self.obtained_at + self.ttl

    def dsn(self, host: str, port: int, dbname: str) -> str:
        return f"host={host} port={port} dbname={dbname} user={self.username} password={self.password}"


class LeaseManager:
    """Talks to OpenBao (hvac client) for one database role."""

    def __init__(self, client, role: str = "orders-app", mount: str = "database",
                 clock: Callable[[], float] = time.monotonic):
        self.client, self.role, self.mount, self.clock = client, role, mount, clock

    def issue(self) -> Credentials:
        r = self.client.secrets.database.generate_credentials(name=self.role, mount_point=self.mount)
        creds = Credentials(r["data"]["username"], r["data"]["password"], r["lease_id"], int(r["lease_duration"]),
                            self.clock())
        log.info("issued database user %s for %ss (lease %s)", creds.username, creds.ttl, creds.lease_id)
        return creds

    def renew(self, creds: Credentials, increment: int) -> Credentials:
        r = self.client.sys.renew_lease(lease_id=creds.lease_id, increment=increment)
        renewed = Credentials(creds.username, creds.password, creds.lease_id, int(r["lease_duration"]), self.clock())
        log.info("renewed %s: asked %ss, got %ss", creds.username, increment, renewed.ttl)
        return renewed

    def revoke(self, creds: Credentials) -> None:
        self.client.sys.revoke_lease(lease_id=creds.lease_id)
        log.info("revoked %s", creds.username)


class LeaseKeeper:
    """Keeps a valid credential at all times; ``tick()`` does one step, ``start()`` runs it in a thread."""

    def __init__(self, manager: LeaseManager, increment: int, on_rotate: Callable[[Credentials], None] = lambda c: None,
                 renew_fraction: float = 2 / 3, rotate_margin: float = 0.2):
        self.manager, self.increment, self.on_rotate = manager, increment, on_rotate
        self.renew_fraction, self.rotate_margin = renew_fraction, rotate_margin
        self.current = manager.issue()
        self.capped = False  # OpenBao gave less than asked: max_ttl reached
        self.renewals = 0
        self.rotations = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def next_action_at(self) -> float:
        c = self.current
        if self.capped:
            return c.expires_at() - self.rotate_margin * c.ttl
        return c.obtained_at + self.renew_fraction * c.ttl

    def tick(self) -> str:
        now = self.manager.clock()
        if now < self.next_action_at():
            return "wait"
        if self.capped:
            old = self.current
            self.current, self.capped = self.manager.issue(), False
            self.rotations += 1
            self.on_rotate(self.current)
            self.manager.revoke(old)
            return "rotated"
        renewed = self.manager.renew(self.current, self.increment)
        self.renewals += 1
        self.capped = renewed.ttl < self.increment
        self.current = renewed
        return "renewed-capped" if self.capped else "renewed"

    def start(self, interval: float = 0.5) -> None:
        def loop():
            while not self._stop.wait(interval):
                try:
                    self.tick()
                except Exception:  # keep trying; the app sees errors on its next query
                    log.exception("lease keeper step failed")

        self._thread = threading.Thread(target=loop, name="lease-keeper", daemon=True)
        self._thread.start()

    def stop(self, revoke: bool = True) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if revoke:
            self.manager.revoke(self.current)
