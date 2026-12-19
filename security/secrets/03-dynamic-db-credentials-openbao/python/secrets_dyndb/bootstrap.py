"""Configure OpenBao's database secrets engine for the orders database (what a platform team runs once).

Author: Animesh Kumar Dubey

After this, nobody (people, CI, the app) holds a long-lived database password:

* OpenBao knows the admin password, and ``rotate_root`` changes it to one only OpenBao knows;
* each ``database/creds/orders-app`` read creates a new Postgres role ``v-...`` that expires;
* revoking the lease (or letting it expire) kills that role's sessions and drops it.
"""

from __future__ import annotations

from dataclasses import dataclass

CREATION = [
    """CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';""",
    """GRANT SELECT, INSERT ON orders TO "{{name}}";""",
    """GRANT USAGE ON SEQUENCE orders_id_seq TO "{{name}}";""",
]
# Dropping a role does not end its open sessions; without the terminate a "revoked" user keeps working.
REVOCATION = [
    """SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';""",
    """REVOKE ALL ON orders FROM "{{name}}";""",
    """REVOKE ALL ON SEQUENCE orders_id_seq FROM "{{name}}";""",
    """DROP ROLE IF EXISTS "{{name}}";""",
]
SCHEMA = "CREATE TABLE IF NOT EXISTS orders (id serial PRIMARY KEY, item text NOT NULL, created_by text NOT NULL)"


@dataclass(frozen=True)
class EngineConfig:
    db_url: str  # as OpenBao reaches Postgres, e.g. postgresql://{{username}}:{{password}}@orders-db:5432/orders
    admin_user: str
    admin_password: str
    connection: str = "orders-db"
    role: str = "orders-app"
    default_ttl: str = "1h"
    max_ttl: str = "24h"
    mount: str = "database"


def configure(client, cfg: EngineConfig, rotate_root: bool = True) -> None:
    """Enable the engine, register the connection and the role, and (by default) rotate the admin password."""
    if f"{cfg.mount}/" not in client.sys.list_mounted_secrets_engines()["data"]:
        client.sys.enable_secrets_engine("database", path=cfg.mount)
    client.secrets.database.configure(
        name=cfg.connection, plugin_name="postgresql-database-plugin", mount_point=cfg.mount,
        allowed_roles=[cfg.role], connection_url=cfg.db_url, username=cfg.admin_user,
        password=cfg.admin_password, verify_connection=True)
    client.secrets.database.create_role(
        name=cfg.role, db_name=cfg.connection, mount_point=cfg.mount, creation_statements=CREATION,
        revocation_statements=REVOCATION, default_ttl=cfg.default_ttl, max_ttl=cfg.max_ttl)
    if rotate_root:
        client.secrets.database.rotate_root_credentials(name=cfg.connection, mount_point=cfg.mount)
