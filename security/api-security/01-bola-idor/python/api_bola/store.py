"""Users, bearer tokens and invoices in SQLite, plus the two ways to read an invoice.

Author: Animesh Kumar Dubey

The vulnerable query selects by id. The fixed query selects by id *and owner* in the same
statement, so there is no window between "load" and "check" and no code path that forgets the
check. A row that exists but belongs to someone else and a row that does not exist return the
same thing (``None``), so the API cannot be used as an existence oracle.
"""

from __future__ import annotations

import secrets
import sqlite3
import threading
import uuid
from dataclasses import dataclass


@dataclass(frozen=True)
class User:
    id: int
    name: str
    role: str


class Store:
    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.tokens: dict[str, User] = {}
        self.db.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, role TEXT NOT NULL);
            CREATE TABLE invoices (id INTEGER PRIMARY KEY, public_id TEXT UNIQUE NOT NULL,
                                   owner_id INTEGER NOT NULL REFERENCES users(id),
                                   amount_cents INTEGER NOT NULL, status TEXT NOT NULL);
        """)
        for uid, name, role in ((1, "alice", "customer"), (2, "bob", "customer"), (3, "carol", "support")):
            self.db.execute("INSERT INTO users VALUES (?, ?, ?)", (uid, name, role))
        for i in range(30):  # ids 1001..1030, owners alternate alice and bob
            self.db.execute("INSERT INTO invoices VALUES (?, ?, ?, ?, 'open')",
                            (1001 + i, str(uuid.uuid4()), 1 + i % 2, 1000 * (i + 1)))

    def login(self, name: str) -> str | None:
        """Lab login (no password): the lesson is authorization, authentication is assumed done."""
        row = self.row("SELECT id, name, role FROM users WHERE name = ?", (name,))
        if row is None:
            return None
        token = secrets.token_urlsafe(24)
        self.tokens[token] = User(row["id"], row["name"], row["role"])
        return token

    def rows(self, sql: str, params: tuple) -> list[dict]:
        """One shared connection: read the rows under the lock, or two requests get each other's rows."""
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, params)]

    def row(self, sql: str, params: tuple) -> dict | None:
        return next(iter(self.rows(sql, params)), None)

    def user_for(self, token: str) -> User | None:
        return self.tokens.get(token)

    # ---------------------------------------------------------------- vulnerable
    def invoice_by_id(self, invoice_id: int) -> dict | None:
        return self.row("SELECT * FROM invoices WHERE id = ?", (invoice_id,))

    def invoice_by_public_id(self, public_id: str) -> dict | None:
        return self.row("SELECT * FROM invoices WHERE public_id = ?", (public_id,))

    def invoices_of(self, owner_id: int) -> list[dict]:
        return self.rows("SELECT * FROM invoices WHERE owner_id = ? ORDER BY id", (owner_id,))

    def set_status(self, invoice_id: int, status: str) -> int:
        with self.lock:
            return self.db.execute("UPDATE invoices SET status = ? WHERE id = ?", (status, invoice_id)).rowcount

    # ---------------------------------------------------------------- fixed
    def invoice_for(self, user: User, invoice_id: int) -> dict | None:
        """Ownership in the query. Support staff may read every invoice (an explicit, tested rule)."""
        if user.role == "support":
            return self.invoice_by_id(invoice_id)
        return self.row("SELECT * FROM invoices WHERE id = ? AND owner_id = ?", (invoice_id, user.id))

    def set_status_for(self, user: User, invoice_id: int, status: str) -> int:
        """Writes are owner-only, even for support: reading and changing are different permissions."""
        with self.lock:
            return self.db.execute("UPDATE invoices SET status = ? WHERE id = ? AND owner_id = ?",
                                   (status, invoice_id, user.id)).rowcount
