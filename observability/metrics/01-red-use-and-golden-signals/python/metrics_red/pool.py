"""A bounded connection pool instrumented the USE way: utilization, saturation, errors.

Author: Animesh Kumar Dubey

* utilization: ``db_pool_connections_active / db_pool_connections_max``
* saturation: ``db_pool_connections_pending`` (threads waiting for a connection)
* errors: ``db_pool_connections_timeout_total`` (waits that gave up)

The names are the ones Micrometer produces for the Java version's gauges, so one query reads both.
"""

from __future__ import annotations

import contextlib
import threading
from typing import Iterator

from prometheus_client import CollectorRegistry, Counter, Gauge


class PoolTimeout(Exception):
    pass


class ConnectionPool:
    def __init__(self, size: int, timeout_s: float, registry: CollectorRegistry):
        self.size, self.timeout_s = size, timeout_s
        self._slots = threading.BoundedSemaphore(size)
        self._lock = threading.Lock()
        self.active = Gauge("db_pool_connections_active", "Connections in use", registry=registry)
        self.max = Gauge("db_pool_connections_max", "Pool size", registry=registry)
        self.pending = Gauge("db_pool_connections_pending", "Threads waiting for a connection", registry=registry)
        self.timeouts = Counter("db_pool_connections_timeout", "Waits that timed out", registry=registry)
        self.max.set(size)

    @contextlib.contextmanager
    def connection(self) -> Iterator[None]:
        self.pending.inc()
        acquired = self._slots.acquire(timeout=self.timeout_s)
        self.pending.dec()
        if not acquired:
            self.timeouts.inc()
            raise PoolTimeout(f"no connection within {self.timeout_s}s")
        self.active.inc()
        try:
            yield
        finally:
            self.active.dec()
            self._slots.release()
