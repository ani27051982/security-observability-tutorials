"""Orders in SQLite, with parameterised queries only.

Author: Animesh Kumar Dubey

Validation rejects ``' OR 1=1 --`` long before it gets here; the placeholders make sure it would
be harmless even if it did (a unit test calls the store directly to prove it).
"""

from __future__ import annotations

import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  sku TEXT NOT NULL,
  quantity INTEGER NOT NULL,
  note TEXT,
  ship_to_email TEXT,
  status TEXT NOT NULL DEFAULT 'open'
)
"""
COLUMNS = ("id", "owner", "sku", "quantity", "note", "ship_to_email", "status")


class OrderStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.execute(SCHEMA)

    def create(self, owner: str, sku: str, quantity: int, note: str | None, email: str | None) -> dict:
        with self.lock:
            cur = self.db.execute("INSERT INTO orders (owner, sku, quantity, note, ship_to_email) VALUES (?, ?, ?, ?, ?)",
                                  (owner, sku, quantity, note, email))
            self.db.commit()
            return self.get(cur.lastrowid, _locked=True)

    def get(self, order_id: int, _locked: bool = False) -> dict | None:
        row = self.db.execute(f"SELECT {', '.join(COLUMNS)} FROM orders WHERE id = ?", (order_id,)).fetchone()
        return dict(zip(COLUMNS, row)) if row else None

    def by_owner(self, owner: str, status: str) -> list[dict]:
        with self.lock:
            rows = self.db.execute(f"SELECT {', '.join(COLUMNS)} FROM orders WHERE owner = ? AND status = ? ORDER BY id",
                                   (owner, status)).fetchall()
        return [dict(zip(COLUMNS, r)) for r in rows]
