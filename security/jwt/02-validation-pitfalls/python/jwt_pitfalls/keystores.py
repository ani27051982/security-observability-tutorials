"""Where a validator finds the key for a ``kid``: two naive stores and the safe one.

Author: Animesh Kumar Dubey

The ``kid`` header is attacker-controlled input. The naive stores use it as a file name and as
part of an SQL string, so the attacker chooses which bytes become the HMAC secret.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from pathlib import Path


class FileKeyStore:
    """NAIVE: ``<dir>/<kid>``. ``kid = "../public/robots.txt"`` reads a public file as the key."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    def lookup(self, kid: str) -> bytes:
        return (self.directory / kid).read_bytes()


class KeyDb(sqlite3.Connection):
    """One connection for every request thread, so one query at a time.

    ``sqlite3`` keeps one prepared statement per SQL text: two threads in the same query mix their
    parameters and rows, and a lookup can return the key of another kid.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._lock = threading.Lock()

    def first_row(self, sql: str, params: tuple = ()) -> tuple | None:
        with self._lock:
            return self.execute(sql, params).fetchone()


class SqlKeyStore:
    """NAIVE: the kid is pasted into SQL. ``nope' UNION SELECT 'attacker-key`` returns a chosen key."""

    def __init__(self, conn: KeyDb) -> None:
        self.conn = conn

    def lookup(self, kid: str) -> bytes:
        row = self.conn.first_row(f"SELECT material FROM jwt_keys WHERE kid = '{kid}'")  # noqa: S608 (the bug)
        if row is None:
            raise KeyError(kid)
        return row[0].encode()


KID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class SafeSqlKeyStore:
    """FIXED: validate the shape of the kid, then a parameterised query (either alone would do)."""

    def __init__(self, conn: KeyDb) -> None:
        self.conn = conn

    def lookup(self, kid: str) -> bytes:
        if not KID_PATTERN.fullmatch(kid):
            raise KeyError("malformed kid")
        row = self.conn.first_row("SELECT material FROM jwt_keys WHERE kid = ?", (kid,))
        if row is None:
            raise KeyError(kid)
        return row[0].encode()


def create_key_db(rsa_public_pem: bytes) -> KeyDb:
    conn = sqlite3.connect(":memory:", check_same_thread=False, factory=KeyDb)
    conn.execute("CREATE TABLE jwt_keys (kid TEXT PRIMARY KEY, material TEXT NOT NULL)")
    conn.execute("INSERT INTO jwt_keys VALUES ('rsa-1', ?)", (rsa_public_pem.decode(),))
    return conn
