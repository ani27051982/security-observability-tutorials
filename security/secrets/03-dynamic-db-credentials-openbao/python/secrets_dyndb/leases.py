"""Issue, renew, rotate and revoke dynamic database credentials.

Author: Animesh Kumar Dubey

A lease has a TTL (``default_ttl``) and can be renewed up to ``max_ttl`` from its creation. The keeper
renews at two thirds of the remaining TTL. When OpenBao grants less than was asked for, the lease
has hit ``max_ttl`` and cannot be extended: the keeper asks for a *new* user before the old one
expires and tells the app to switch (``on_rotate``). On shutdown it revokes the lease, so the user
disappears immediately instead of at expiry.

When a renewal fails there are two cases. OpenBao cannot be reached: the lease is still good, so the
keeper tries again, slower each time, until the lease runs out. The lease is gone (it expired during
an outage, somebody revoked it, or it cannot be renewed): no retry brings it back, so the keeper asks
for a new user.
"""

from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from hvac.exceptions import InvalidRequest

log = logging.getLogger("orders.leases")


class LeaseRefused(Exception):
    """OpenBao answered and will not extend this lease, for example ``lease not found``."""


class NoLiveCredentials(Exception):
    """The last user's lease ran out and OpenBao has not issued a new one yet."""


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str = field(repr=False)
    lease_id: str
    ttl: int  # seconds granted at issue or last renewal
    obtained_at: float  # monotonic clock, read before the request: we never think a lease lives longer than it does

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
        asked_at = self.clock()
        r = self.client.secrets.database.generate_credentials(name=self.role, mount_point=self.mount)
        creds = Credentials(r["data"]["username"], r["data"]["password"], r["lease_id"], int(r["lease_duration"]),
                            asked_at)
        log.info("issued database user %s for %ss (lease %s)", creds.username, creds.ttl, creds.lease_id)
        return creds

    def renew(self, creds: Credentials, increment: int) -> Credentials:
        asked_at = self.clock()
        try:
            r = self.client.sys.renew_lease(lease_id=creds.lease_id, increment=increment)
        except InvalidRequest as e:  # HTTP 400; "unreachable", 403 and 5xx are other exceptions
            raise LeaseRefused(str(e)) from e
        renewed = Credentials(creds.username, creds.password, creds.lease_id, int(r["lease_duration"]), asked_at)
        log.info("renewed %s: asked %ss, got %ss", creds.username, increment, renewed.ttl)
        return renewed

    def revoke(self, creds: Credentials) -> None:
        self.client.sys.revoke_lease(lease_id=creds.lease_id)
        log.info("revoked %s", creds.username)


class LeaseKeeper:
    """Keeps a valid credential at all times; ``tick()`` does one step, ``start()`` runs it in a thread."""

    def __init__(self, manager: LeaseManager, increment: int, on_rotate: Callable[[Credentials], None] = lambda c: None,
                 renew_fraction: float = 2 / 3, rotate_margin: float = 0.2, max_backoff: float = 30.0):
        self.manager, self.increment, self.on_rotate = manager, increment, on_rotate
        self.renew_fraction, self.rotate_margin, self.max_backoff = renew_fraction, rotate_margin, max_backoff
        self.current = manager.issue()
        self.capped = False  # OpenBao gave less than asked: max_ttl reached
        self.renewals = 0
        self.rotations = 0
        self._backoff = 0.0  # seconds; 0 while OpenBao answers
        self._retry_at = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def live(self) -> Credentials:
        """The user to open a connection with; never one whose lease has run out."""
        c = self.current
        if self.manager.clock() >= c.expires_at():
            raise NoLiveCredentials(f"the lease of {c.username} ran out and OpenBao has not issued a new user yet")
        return c

    def next_action_at(self) -> float:
        c = self.current
        if self._backoff:
            return self._retry_at
        if self.capped:
            return c.expires_at() - self.rotate_margin * c.ttl
        return c.obtained_at + self.renew_fraction * c.ttl

    def tick(self) -> str:
        if self.manager.clock() < self.next_action_at():
            return "wait"
        try:
            action = self._renew_or_replace()
        except Exception:
            self._back_off()
            raise
        self._backoff = 0.0
        return action

    def _back_off(self) -> None:
        """1, 2, 4 ... max_backoff seconds, minus up to half at random: many apps wait for the same OpenBao."""
        self._backoff = min(self.max_backoff, 2 * self._backoff or 1.0)
        now, expires = self.manager.clock(), self.current.expires_at()
        self._retry_at = now + self._backoff * random.uniform(0.5, 1)
        if now < expires:  # do not sleep past the moment the user stops working
            self._retry_at = min(self._retry_at, expires)

    def _renew_or_replace(self) -> str:
        if self.capped:
            return self._replace("rotated")
        if self.manager.clock() >= self.current.expires_at():
            return self._replace("reissued")  # gone: a renewal can only be refused
        try:
            renewed = self.manager.renew(self.current, self.increment)
        except LeaseRefused as e:
            log.warning("OpenBao refused to renew %s (%s): asking for a new user", self.current.username, e)
            return self._replace("reissued")
        self.renewals += 1
        self.capped = renewed.ttl < self.increment
        self.current = renewed
        return "renewed-capped" if self.capped else "renewed"

    def _replace(self, action: str) -> str:
        old = self.current
        self.current, self.capped = self.manager.issue(), False  # if this fails, the old user stays current
        self.rotations += 1
        self.on_rotate(self.current)
        try:
            self.manager.revoke(old)
        except Exception as e:  # we have switched already; the old user ends with its lease
            log.warning("could not revoke %s: %r", old.username, e)
        return action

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
