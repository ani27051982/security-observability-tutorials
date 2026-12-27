# A01:2025 Broken Access Control: five attacks a signed-in user runs, and the server-side checks that stop them

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, uvicorn 0.58), Java 21 (Spring Boot 4.2.1, Spring Security 7), pytest 9, JUnit 5.
> `make test` runs the Python tests from inside this folder; `make java` runs both JUnit suites with the 90% coverage gate.

Part of [OWASP Top 10](../). The next lesson, [A02 Security Misconfiguration](../a02-security-misconfiguration/), covers the routes that are open because of a setting rather than a missing line of code; [A05 Injection](../a05-injection/) covers the same "user input picks the object" mistake one layer down, in SQL. Related in engineering-tutorials: [database security, roles and row-level security](https://github.com/ani27051982/engineering-tutorials/tree/main/databases/sql/security) (the same owner check, enforced by PostgreSQL instead of the app) and [Spring Boot 4](https://github.com/ani27051982/engineering-tutorials/tree/main/spring/spring-boot/spring-boot-4).

![A01 architecture: in the middle the attacker, alice, a real user with role user, runs owasp_a01_attacks.py (IDOR, ../secret.txt, GET /admin/report, DELETE /api/users/carol, PATCH /api/me with role admin). On the left the vulnerable apps authenticate only and look data up by id: 5 of 5 attacks succeed. On the right the fixed apps deny by default and check owner, path and fields: 0 of 5 succeed, answering 401, 403, 404, 400, 422, each with a security_event log line.](docs/architecture.png)

*Rendered by [`tools/render_diagrams.py`](../../../tools/render_diagrams.py) from [`docs/architecture.yaml`](docs/architecture.yaml) ([SVG](docs/architecture.svg)). The Mermaid diagram shows the same flow.*

```mermaid
flowchart LR
  A[alice<br/>role user, valid password] --> S[owasp_a01_attacks.py<br/>5 attacks]
  S -->|same requests| V[vulnerable<br/>FastAPI and Spring Boot<br/>authentication only]
  S -->|same requests| F[fixed<br/>FastAPI and Spring Boot<br/>deny by default]
  V --> VR[5 of 5 succeed<br/>200 OK]
  F --> FR[0 of 5 succeed<br/>401 403 404 400 422]
  F -.->|one JSON line per refusal| L[security_event log]
```

## The problem

Every request in this lesson carries a **valid** password. The login works; what is missing is the second question: *may this user do this to this object?* OWASP has ranked broken access control first in both the 2021 and the 2025 Top 10, and the reason is visible in the vulnerable code: each hole is one missing line, the app works perfectly for honest users, and no functional test fails. Against the vulnerable apps alice, an ordinary user, gets (all numbers from [`golden/attack_matrix.json`](tests/regression/golden/attack_matrix.json)):

| Attack | What alice sends | Vulnerable answer | What leaks |
|---|---|---|---|
| IDOR (insecure direct object reference) | `GET /api/invoices/1001..1005` | 200 for 4 ids, 404 for 1005 | bob's invoice (9,800 EUR, his IBAN) and carol's |
| Path traversal | `GET /api/files?name=../secret.txt` | 200 | `db_password=...` from outside the documents folder; an absolute path works too |
| Forced browsing | `GET /admin/report`, no credentials | 200 | every user and role, total revenue 10,275 EUR |
| Missing function-level check | `DELETE /api/users/carol` | 200 | carol's account is gone |
| Mass assignment | `PATCH /api/me {"role": "admin"}` | 200 | alice is now an admin, and every admin route opens |

Ids are sequential, so the IDOR "attack" is a `for` loop: five requests found two other customers' invoices. At 50 requests per second a script walks a million invoice ids in under six hours, and nothing in a typical access log looks wrong, because every request is authenticated and returns 200.

## When to use it and when not to

**Use these patterns when**

- Any object is addressed by an id the client sends (path, query, body, GraphQL argument). The owner check belongs in the query or right after it, never in the UI.
- Some routes are for a subset of users. Put them behind a check that is attached to the route group (a router dependency, a `SecurityFilterChain` matcher, `@PreAuthorize`), so a new route inherits it.
- A file name, report name or template name comes from the request. Resolve it and compare it with the folder, after symlinks.
- Request bodies are bound onto domain objects. Bind onto an explicit allowlist (a Pydantic model with `extra="forbid"`, `DataBinder.setAllowedFields`).

**Do not rely on**

- Unguessable ids (UUIDs) as the only control. They slow enumeration but leak through logs, referrers, shared links and other endpoints; the check is still needed.
- Hiding routes from the UI or the OpenAPI document. `/admin/report` was never linked and the first request found it.
- A gateway or front-end check alone. The fixed apps check in the service itself; a gateway is a second layer, not the first.
- Answering 403 for someone else's object. It tells the attacker the id exists; the fixed apps answer 404 for both.

## Requirements

**Functional (checked by the tests)**

- Five attacks, written once in [`tests/owasp_a01_attacks.py`](tests/owasp_a01_attacks.py), succeed against both vulnerable apps and fail against both fixed apps.
- Fixed apps: the owner (or an admin) reads an invoice; anyone else gets 404, identical to a missing id. Files resolve inside the documents folder only (`..`, absolute paths, symlinks, `.` and names with NUL refused with 400). `/admin/**` and `DELETE /api/users/{name}` need the admin role (401 without credentials, 403 with a user's). `PATCH /api/me` accepts only the display name; any other field is 422 and nothing is written.
- Every refusal in the fixed apps writes one JSON log line with `security_event`, user, method, path and the reason (for a bad path, the file name): a missing or wrong password (401), a missing role (403), someone else's invoice (404), a path outside the folder (400) and a forbidden field (422).

**Non-functional**

- Apps bind to 127.0.0.1 and start only from tests or `make run-*`. Users come from `OWASP_A01_USERS` / `lesson.users`; without them every password is random, so nobody can sign in. Test passwords are made up per run.
- Python unit and regression tests finish in about 1 s with 100% line coverage of both packages; each Java module passes `mvn verify` with at least 90% line coverage (JaCoCo); the integration test starts four servers in about 15 s once the jars exist.

## How it works

The vulnerable and fixed apps have the same routes and data. The differences are a handful of lines.

**1. Deny by default.** The fixed FastAPI app hangs every API route on a router whose dependency authenticates, and admin routes on a router whose dependency also checks the role. A route added later inherits the check; forgetting it is not possible by omission.

```python
# fixed/python/owasp_a01_fixed/app.py
api = APIRouter(prefix="/api", dependencies=[Depends(current_user)])
admin = APIRouter(dependencies=[Depends(admin_user)])     # admin_user = current_user + role == "admin"

@admin.delete("/api/users/{name}")                         # vulnerable: @app.delete(...) with current_user only
```

Spring Security does the same in the filter chain, with `denyAll()` as the fall-through and method security for the delete:

```java
// fixed/java/.../SecurityConfig.java                       vulnerable: .requestMatchers("/healthz", "/admin/**").permitAll()
.requestMatchers("/healthz", "/error").permitAll()
.requestMatchers("/admin/**").hasRole("ADMIN")
.requestMatchers("/api/**").authenticated()
.anyRequest().denyAll()

// fixed/java/.../ApiController.java
@DeleteMapping("/api/users/{name}")
@PreAuthorize("hasRole('ADMIN')")
```

**2. The object-level check (IDOR).** Look the object up, then compare its owner with the caller, and answer 404 whether it is missing or someone else's:

```python
found = invoices.get(invoice_id)
if not found or (found["owner"] != me and users[me]["role"] != "admin"):
    raise HTTPException(404, "no such invoice")   # same answer: no enumeration oracle
```

```java
if (found == null || (!found.owner().equals(me.getName()) && !admin)) {
    return ResponseEntity.notFound().build();
}
```

In a real service the owner goes into the query itself (`WHERE id = ? AND owner_id = ?`), or into PostgreSQL row-level security, so a forgotten `if` cannot leak a row.

**3. Paths stay inside the folder.** `Path("docs") / "../secret.txt"` is a path *outside* `docs`, and `Path("docs") / "/etc/passwd"` is just `/etc/passwd` (Java's `resolve` behaves the same). The fix resolves the result, following symlinks, and checks containment:

```python
root = base.resolve()
target = (root / name).resolve()
return target if target.is_relative_to(root) and target != root else None
```

```java
Path base = root.toRealPath();
Path target = base.resolve(name).normalize();
if (Files.exists(target)) target = target.toRealPath();          // a symlink inside docs pointing out
return target.startsWith(base) && !target.equals(base) ? Optional.of(target) : Optional.empty();
```

Comparing strings (`name.contains("..")`) is the usual broken attempt: it misses absolute paths, symlinks and encodings. Compare resolved paths.

**4. Mass assignment.** The vulnerable apps copy the whole body onto the user (`users[me].update(body)`, and in Java Spring's own `DataBinder`, which writes any property that has a setter). The fixed apps accept an explicit list of fields:

```python
class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")      # {"role": ...} -> 422
    display_name: str = Field(min_length=1, max_length=60)
```

```java
Set<String> refused = new TreeSet<>(body.keySet());
refused.removeAll(EDITABLE);                       // EDITABLE = {"displayName"}
if (!refused.isEmpty()) return ResponseEntity.status(422)...;   // all or nothing
binder.setAllowedFields(EDITABLE.toArray(String[]::new));
```

The Java fix checks first and binds second, so a request with one good and one forbidden field changes nothing.

**5. Telemetry.** Every refusal is one JSON line on the `owasp_a01_fixed.security` logger, the event an alert rule counts (for example, more than 20 `access_denied` with `reason=not_owner` from one user in five minutes is enumeration, not a typo). The recorded lines are in [`golden/security_events.json`](tests/regression/golden/security_events.json):

```json
{"invoice": 1002, "method": "GET", "path": "/api/invoices/1002", "reason": "not_owner", "security_event": "access_denied", "user": "alice"}
```

The values come from the caller, so they are escaped as JSON strings, quotes, backslashes and line breaks included. If only the quotes were escaped, a file name with a line break in it would write a second log line of the attacker's choice, for example a fake successful login.

## Run it

| Target | What it does |
|---|---|
| `make test` | all Python tests (unit, regression, integration) |
| `make unit` / `make regression` / `make integration` | one level |
| `make golden` | rewrite `tests/regression/golden/` after a deliberate change |
| `make java` | `mvn verify` for both Spring Boot modules (exploit tests, 90% line coverage) |
| `make run-vulnerable` / `make run-fixed` | uvicorn on 127.0.0.1:8101 / 8102 with demo users (`alice` / `alice-demo-only`) |
| `make run-java-vulnerable` / `make run-java-fixed` | Spring Boot on 127.0.0.1:8103 / 8104 |

Try it by hand against `make run-vulnerable`:

```bash
curl -u alice:alice-demo-only localhost:8101/api/invoices/1002            # bob's invoice
curl -u alice:alice-demo-only 'localhost:8101/api/files?name=../app.py'   # the app's own source
curl localhost:8101/admin/report                                          # no credentials at all
```

## What the tests prove

| Test file | Level | What it proves |
|---|---|---|
| [`tests/unit/test_a01_exploits_unit.py`](tests/unit/test_a01_exploits_unit.py) | unit | 5 attacks x 2 apps: each succeeds on vulnerable, fails on fixed; the fixed owner, admin and path rules (6 traversal variants incl. symlink and absolute); one `security_event` per refusal; users from the environment or random |
| [`tests/regression/test_a01_regression.py`](tests/regression/test_a01_regression.py) | regression | the full attack matrix (every status code, what was stolen) and the fixed app's security events equal the golden files |
| [`tests/integration/test_a01_live_servers.py`](tests/integration/test_a01_live_servers.py) | integration | the same script over real HTTP against uvicorn and the Spring Boot jars, vulnerable and fixed: all four equal `attack_matrix.json` |
| [`vulnerable/java/.../A01VulnExploitTest.java`](vulnerable/java/src/test/java/dev/animesh/secobs/owasp/a01/vuln/A01VulnExploitTest.java) | JUnit | IDOR, `../` and absolute traversal, open `/admin/report`, delete as a user, `role` via `DataBinder` all succeed |
| [`fixed/java/.../A01FixedExploitTest.java`](fixed/java/src/test/java/dev/animesh/secobs/owasp/a01/fixed/A01FixedExploitTest.java) | JUnit | the same attacks get 404, 400, 401/403, 403 and 422; the log carries the JSON events; a file name with a line break cannot forge a second one |
| `StoreDefaultsTest.java` (both modules) | JUnit | without configured users every password is random |

## Failure modes

| What breaks in production | How this lesson shows it | Fix |
|---|---|---|
| A new endpoint ships without the check | the vulnerable `DELETE /api/users/{name}` has authentication but no role | attach checks to route groups (router dependency, filter chain with `denyAll()` last), and test that every route refuses an anonymous and a low-privilege caller |
| 403 for other people's objects reveals which ids exist | fixed apps answer 404 for 1002 (bob's) and 9999 (missing) alike | one answer for "missing" and "not yours"; log the difference server-side |
| Path check by string matching | `name.contains("..")` would miss `/abs/path` and a symlink; the tests send both | resolve, then compare resolved paths; keep user files out of the app's own tree |
| ORM or binder writes fields the client should not control | `DataBinder` writes `role` in the vulnerable Java app | explicit DTO or allowlist; reject unknown fields (`extra="forbid"`, `FAIL_ON_UNKNOWN_PROPERTIES`) |
| Partial update on a rejected request | the fixed Java app checks the whole body before binding anything | validate first, then write, in one place |
| Nobody notices enumeration | the vulnerable app logs nothing unusual: every request is 200 | count `security_event` lines per user and alert on bursts |

## Real-world notes

- **Where the check lives.** Teams at scale move the owner check into the data layer: a repository method that takes the caller (`findByIdAndOwner`), PostgreSQL row-level security keyed on a session variable, or a policy engine (OPA, Cedar, Spring Authorization Manager) called with subject, action and resource. The trade-off is latency and one more system to run against a check that is easy to forget in code.
- **Testing it.** The pattern used here, one attack script run against every implementation and compared with a recorded matrix, scales to an "authorisation matrix" test: every route x every role x own/other object, generated from the OpenAPI document. It catches the forgotten route on the day it is added.
- **SSRF moved here.** OWASP 2025 folds server-side request forgery into A01: the server fetching a URL the client chose is the same mistake (the client picks the object) at the network layer, with the same fix (an allowlist checked after resolution).
- **Ids.** Random ids (UUIDv4/v7) are cheap and remove the `for` loop, so use them, but treat them as identifiers, not secrets: the object check stays.
- **Logs are part of the control.** Without the `security_event` lines, the attacks above look like normal traffic. With them, a burst of `not_owner` refusals from one account is one of the cheapest high-signal alerts a team can run.
