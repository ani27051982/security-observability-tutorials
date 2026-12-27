"""A record store on envelope encryption, with the rotation job: rotate the KEK, re-wrap, retire the old KEK.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from . import envelope
from .kek import Kek


@dataclass
class RewrapStats:
    records: int = 0
    rewrapped: int = 0
    bytes_rewritten: int = 0  # wrapped DEKs written
    data_bytes_untouched: int = 0  # ciphertext bytes neither read nor written


class RecordStore:
    def __init__(self, kek: Kek):
        self.kek = kek
        self.rows: dict[str, str] = {}  # id -> envelope JSON, as a database column would hold it
        self._lock = threading.Lock()  # makes _replace the UPDATE ... WHERE a database gives you

    def put(self, record_id: str, plaintext: bytes) -> None:
        row = envelope.encrypt(self.kek, plaintext, record_id.encode()).to_json()
        with self._lock:
            self.rows[record_id] = row

    def _replace(self, record_id: str, old: str, new: str) -> bool:
        """Write ``new`` only if the row is still ``old``: UPDATE ... SET row = :new WHERE id = :id AND row = :old."""
        with self._lock:
            if self.rows[record_id] != old:
                return False
            self.rows[record_id] = new
            return True

    def get(self, record_id: str) -> bytes:
        return envelope.decrypt(self.kek, envelope.Envelope.from_json(self.rows[record_id]), record_id.encode())

    def kek_versions(self) -> dict[int, int]:
        counts: dict[int, int] = {}
        for row in list(self.rows.values()):
            v = envelope.Envelope.from_json(row).kek_version
            counts[v] = counts.get(v, 0) + 1
        return dict(sorted(counts.items()))

    def rewrap_all(self) -> RewrapStats:
        stats = RewrapStats()
        for rid in list(self.rows):  # a copy: requests keep writing while the job runs
            while True:
                row = self.rows[rid]
                env = envelope.Envelope.from_json(row)
                new = envelope.rewrap(self.kek, env, rid.encode())
                if new is env or self._replace(rid, row, new.to_json()):
                    break  # else a request wrote the record meanwhile: read it again, never put the old one back
            stats.records += 1
            stats.data_bytes_untouched += len(env.ciphertext)
            if new is not env:
                stats.rewrapped += 1
                stats.bytes_rewritten += len(new.wrapped_dek)
        return stats
