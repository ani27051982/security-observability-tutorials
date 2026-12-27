# Dynamic database credentials: OpenBao issues a Postgres user per app instance, and it expires

Author: Animesh Kumar Dubey

> OpenBao 2.7.4 (database secrets engine, dev mode), Postgres 18.1, Python 3.13 with hvac and psycopg 3, Spring Boot 4.2 with Testcontainers 2. From this folder: `make test`; `make java`; `make up creds run` to watch users come and go.

Third lesson of [security/secrets](../). Builds on [02-config-and-twelve-factor](../02-config-and-twelve-factor/) (a static password loaded safely) and removes the static password altogether. Postgres roles and grants: [engineering-tutorials sql/security](https://github.com/ani27051982/engineering-tutorials/tree/main/databases/sql/security); pooling, which rotation has to respect: [connection-pooling](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/scalability/connection-pooling).

![The app's LeaseKeeper asks OpenBao for credentials; OpenBao creates a Postgres role with VALID UNTIL; the keeper renews the lease and, when max_ttl caps it or the lease is gone, gets a new user; at expiry or revocation OpenBao terminates the role's sessions and drops it](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
sequenceDiagram
  participant A as App (LeaseKeeper)
  participant B as OpenBao
  participant P as Postgres
  A->>B: read database/creds/orders-app
  B->>P: CREATE ROLE "v-..." VALID UNTIL now+4s, then GRANT SELECT, INSERT
  B-->>A: user, password, lease (4s)
  A->>B: renew lease (at 2/3 TTL), again and again
  B-->>A: granted less than asked (max_ttl 12s reached)
  A->>B: read new creds (at 80% of the last TTL), switch, revoke old lease
  B->>P: pg_terminate_backend, then DROP ROLE old user
  Note over A,B: OpenBao unreachable: retry after 1, 2, 4 ... 30 s while the lease lives
  A->>B: renew lease
  B-->>A: 400 lease not found (it expired, or somebody revoked it)
  A->>B: read new creds, switch
```

## The problem

A static database password lives for years. It is in the app's config, in the CI secret store, on the DBA's laptop and in the last three leaked `.env` files ([01](../01-finding-leaked-secrets/)). Rotating it means changing every consumer at once, so nobody does. When it leaks, the attacker's access lasts as long as the password: years.

With dynamic credentials every app instance gets its own Postgres user, which in the tests:

| Property | Measured |
|---|---|
| lifetime without renewal | gone within seconds of its 4 s TTL (role dropped, login refused) |
| maximum lifetime with renewals | 12 s (`max_ttl`): renewing past it is refused, the keeper switches users |
| privileges | `SELECT, INSERT` on `orders` only; `DELETE` fails with `InsufficientPrivilege` |
| open sessions after revoke | terminated: the next query on an open connection fails |
| the admin password from the setup | no longer works after `rotate-root` |
| app availability across rotations | every request succeeds for 16 s while users change at least once |

Production uses hours, not seconds (`default_ttl 1h`, `max_ttl 24h`), but the mechanics are identical, and a leaked credential is useless within a day at most, often within an hour.

## When to use it and when not to

**Use it** for services that talk to a database you control, especially many instances (each gets its own user, so `pg_stat_activity` and the audit log show which pod ran a query) and anything handling sensitive data.

**Use static roles** (OpenBao's `static-roles`, a fixed username whose password OpenBao rotates) when the database user must own objects or cannot be created per instance (some managed databases limit roles, legacy apps hold a username).

**Do not** use per-request credentials: each `CREATE ROLE` is a catalog write, and thousands per second hurt Postgres. One user per instance, renewed, is the pattern.

## Requirements

**Functional**

- `bootstrap.configure` enables the engine, registers `orders-db` with the admin user, creates the role `orders-app` (creation and revocation SQL, TTLs) and rotates the admin password so only OpenBao knows it.
- A `database/creds/orders-app` read returns a working user named `v-...` with `VALID UNTIL` set and only `SELECT, INSERT`.
- A lease that is not renewed expires; OpenBao drops the role and the password stops working.
- Renewals extend the lease up to `max_ttl` and no further.
- `LeaseKeeper` renews at 2/3 of the TTL; when a renewal is capped it gets a new user at 80% of the remaining TTL, switches, and revokes the old lease; on shutdown it revokes the current lease.
- When OpenBao is unreachable the keeper keeps the user and tries again until the lease runs out. When the lease is gone (expired in an outage, revoked, not renewable) it asks for a new user, and until it has one the app opens no connection with the dead one.
- The Python and Java apps write every row as the current dynamic user and keep working through rotations.

**Non-functional**

- No password in any `repr`/`toString`, log line or config file. The only long-lived secret is how the app authenticates to OpenBao (a dev token here; Kubernetes or AppRole auth in production).
- Failed calls back off from 1 to 30 seconds with random jitter, so many instances do not return to a recovering OpenBao in the same second.
- Revocation ends open sessions (`pg_terminate_backend`), so a revoked user cannot keep working on a pooled connection.

## How it works

The role definition ([bootstrap.py](python/secrets_dyndb/bootstrap.py), [EngineBootstrap.java](java/src/main/java/dev/animesh/secobs/secrets/dyndb/EngineBootstrap.java)):

```python
CREATION = [
    """CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';""",
    """GRANT SELECT, INSERT ON orders TO "{{name}}";""",
    """GRANT USAGE ON SEQUENCE orders_id_seq TO "{{name}}";""",
]
REVOCATION = [
    """SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';""",
    ...
    """DROP ROLE IF EXISTS "{{name}}";""",
]
```

`VALID UNTIL` is a second lock: even if OpenBao is down when the lease expires, Postgres refuses new logins. It does not end existing sessions, which is why the revocation statements start with `pg_terminate_backend`; without it, `DROP ROLE` leaves open connections working (`test_revoke_ends_open_sessions_and_drops_the_role`).

The keeper ([leases.py](python/secrets_dyndb/leases.py), [LeaseKeeper.java](java/src/main/java/dev/animesh/secobs/secrets/dyndb/LeaseKeeper.java)) is one decision per tick:

```python
def tick(self):
    if now < self.next_action_at():          # 2/3 of TTL, or 80% of it once capped
        return "wait"
    if self.capped:                          # max_ttl reached: new user, switch, revoke old
        return self._replace("rotated")
    if now >= self.current.expires_at():     # the lease is gone, for example after an outage
        return self._replace("reissued")
    try:
        renewed = self.manager.renew(self.current, self.increment)
    except LeaseRefused:                     # HTTP 400, "lease not found": no retry brings it back
        return self._replace("reissued")
    self.capped = renewed.ttl < self.increment   # OpenBao granted less: we hit max_ttl
```

(shortened: in the file `tick` also counts, logs and backs off when a call fails.)

Over 180 simulated seconds with `ttl 30s, max_ttl 90s` it renews at 20, 40 and 60 s, gets only 10 s at 80 s, switches users at 88 s (2 s before the old one expires), and repeats ([golden/keeper_timeline.json](tests/regression/golden/keeper_timeline.json)). Python and Java produce the same timeline.

A failed renewal has two causes that need opposite answers. If OpenBao cannot be reached, the lease is still good: keep the user, try again, slower each time, but never sleep past the expiry. If OpenBao answers `400 lease not found`, or the lease has run out by the app's own clock, retrying can never help: ask for a new user. A keeper that treats both as "try again" looks fine in every test without an outage. Run through a 60-second outage in the simulation, such a keeper was still renewing the dead lease nine minutes later, one failed call per tick, while no query could log in. A `400` is not always the end of the lease, though: OpenBao 2.7.4 also answers `400 failed to renew entry` when Postgres is down. So the keeper gives up the old user only once the new one is in hand, and renews again if creating one fails too.

Connections are opened as whoever the keeper holds now: Python's `connect(keeper, ...)`, Java's `RotatingDataSource.getConnection()`. Both ask `keeper.live()`, which raises when the lease has run out instead of sending a dead login to Postgres. Sessions still open as the dead user end as at any rotation: OpenBao's revocation SQL terminates them, at the latest when it is back. The Spring app renews from a `@Scheduled` method and revokes in the keeper bean's `destroyMethod`.

## Run it

```bash
make up            # Postgres + OpenBao, engine configured with ttl 30s, max_ttl 2m
make creds         # one user, visible in pg_roles with its expiry
make run           # Python app; GET /db-user shows the user, renewals and rotations
make run-java      # the same in Spring Boot
make down
make unit regression integration java
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_dyndb_leases_unit.py](tests/unit/test_dyndb_leases_unit.py) | against a fake OpenBao with max_ttl rules: renew at 2/3, capped renewal, rotation before expiry, old lease revoked, thread loop survives errors, stop revokes; an outage shorter than the lease keeps the user, a longer one ends with exactly one new user; a revoked lease is replaced; 200 keepers do not retry in the same second; bootstrap calls in order; the app writes as the current user and revokes on shutdown; no password in reprs or logs |
| regression | [tests/regression/test_dyndb_timeline.py](tests/regression/test_dyndb_timeline.py) | the keeper's decisions over 180 simulated seconds and the role SQL vs [golden](tests/regression/golden) |
| integration | [tests/integration/test_dyndb_openbao.py](tests/integration/test_dyndb_openbao.py) | real OpenBao and Postgres: root rotated away; user is `v-...` with `VALID UNTIL` and no `DELETE`; an unrenewed user is dropped and refused; renewals capped at max_ttl; revoke kills an open session; keeper rotates with no failed query; with OpenBao paused for longer than the TTL the keeper ends up on a new, working user, and the same after an operator revokes the lease; the app serves 16 s of writes across rotations and its last user is revoked on shutdown |
| java | [LeaseKeeperTest.java](java/src/test/java/dev/animesh/secobs/secrets/dyndb/LeaseKeeperTest.java), [DyndbContainersTest.java](java/src/test/java/dev/animesh/secobs/secrets/dyndb/DyndbContainersTest.java) | the same keeper timeline and outages against an in-process fake; Spring Boot against Testcontainers OpenBao + Postgres: writes as ≥2 dynamic users, writes again as a new user after OpenBao was paused for 8 s, an unrenewed user stops working |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| App keeps using an expired user | without the keeper the user is dropped in seconds | renew at 2/3 TTL, rotate when capped |
| Renewal "works" but the lease still dies | capped renewal returns less than asked | compare granted with requested; switch users before expiry |
| Revoked user keeps working on pooled connections | `DROP ROLE` alone leaves sessions | `pg_terminate_backend` in revocation SQL; evict the pool on rotation |
| OpenBao down at renewal time | keeper logs and retries after 1, 2, 4 ... 30 s with jitter, the user keeps working | TTL long enough to ride out an outage (hours; the renewal at 2/3 leaves a third of the TTL), alerts on renewal failures |
| Outage longer than the lease, or an operator revoked it | renewing answers `400 lease not found` for ever | tell "unreachable" from "gone"; for a gone lease ask for a new user |
| Admin password still known to people | it worked until `rotate-root` | rotate root right after setup; break-glass through OpenBao |
| `CREATE ROLE` storm | per-request credentials | one user per instance |
| Objects owned by a dynamic user block `DROP ROLE` | the role only gets DML grants | migrations run as a separate owner role; or `REASSIGN OWNED` in revocation |

## Real-world notes

- The app still needs one secret: how it authenticates to OpenBao. On Kubernetes that is the pod's service-account token ([04](../04-kubernetes-external-secrets/) uses the same Kubernetes auth), on VMs AppRole or cloud IAM auth. Nothing long-lived is stored with the app.
- Agents (OpenBao/Vault Agent, the CSI provider) can do the renewal and write a file the app re-reads; Spring Cloud Vault does it in-process. Either way, the pool must pick up the new user: HikariCP via `HikariConfigMXBean.setUsername/setPassword` plus `softEvictConnections()`.
- Each dynamic user is visible in `pg_stat_activity.usename` and in `log_connections`, which turns "who ran this query" from "the app" into "pod orders-7d9f, lease X". Keep `default_ttl` in hours so there are not thousands of roles.
- Lease counts are OpenBao's main scaling cost: every lease is tracked and revoked. Short TTLs times many instances times frequent restarts means many leases; revoking on shutdown (as the keeper does) keeps the count down.
