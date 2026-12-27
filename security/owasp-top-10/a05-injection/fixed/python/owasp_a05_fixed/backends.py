"""The two backends the shop talks to: a SQL database (SQLite in tests, PostgreSQL in integration)
and an LDAP directory (ldap3's in-memory mock). The same backends as the vulnerable app, so only the calls differ.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading

from ldap3 import MOCK_SYNC, OFFLINE_SLAPD_2_4, Connection, Server

PRODUCTS = [(1, "keyboard", "hardware", 49), (2, "monitor", "hardware", 189), (3, "ide licence", "software", 99)]
BASE_DN = "ou=people,dc=shop,dc=example"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Database:
    """A DB-API connection plus its placeholder style (``?`` for SQLite, ``%s`` for psycopg)."""

    def __init__(self, url: str | None, passwords: dict[str, str]) -> None:
        if url and url.startswith("postgresql"):
            import psycopg

            self.conn, self.mark = psycopg.connect(url, autocommit=True), "%s"
        else:
            self.conn, self.mark = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None), "?"
        self.lock = threading.Lock()  # one shared connection: a second statement must wait until the rows are read
        m = self.mark
        self.query("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price_eur INTEGER)")
        self.query("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)")
        for row in PRODUCTS:
            self.query(f"INSERT INTO products VALUES ({m}, {m}, {m}, {m}) ON CONFLICT DO NOTHING", row)
        for i, (name, password) in enumerate(sorted(passwords.items()), start=1):
            self.query(f"INSERT INTO users VALUES ({m}, {m}, {m}) ON CONFLICT DO NOTHING", (i, name, sha256(password)))

    def query(self, sql: str, params: tuple = ()) -> list[tuple]:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute(sql, params)
            return cur.fetchall() if cur.description else []


def directory(passwords: dict[str, str]) -> Server:
    """An in-memory LDAP server with one entry per user (uid, userPassword)."""
    server = Server("shop-ldap", get_info=OFFLINE_SLAPD_2_4)
    admin = Connection(server, user="cn=admin,dc=shop,dc=example", password=secrets.token_hex(8), client_strategy=MOCK_SYNC)
    admin.strategy.add_entry("cn=admin,dc=shop,dc=example", {"userPassword": admin.password, "sn": "admin"})
    for name, password in passwords.items():
        admin.strategy.add_entry(f"uid={name},{BASE_DN}", {"uid": name, "userPassword": password, "cn": name.title(),
                                                           "sn": name, "objectClass": "inetOrgPerson"})
    admin.bind()
    server.lesson_admin = admin  # the service account the app searches with
    return server


def default_passwords(given: dict[str, str] | None) -> dict[str, str]:
    return given or {"admin": secrets.token_urlsafe(12), "alice": secrets.token_urlsafe(12)}
