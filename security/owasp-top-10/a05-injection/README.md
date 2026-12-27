# A05:2025 Injection: SQL (UNION, login bypass, time-based blind on PostgreSQL), shell, template and LDAP injection, and the one rule that fixes all four

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, sqlite3, psycopg 3.3, Jinja2 3.1, ldap3 2.9), Java 21 (Spring Boot 4.2.1, JdbcTemplate, H2, SpEL, UnboundID LDAP SDK), PostgreSQL `postgres:18.7-alpine`, Testcontainers 2.0.5, pytest 9, JUnit 5.
> `make setup` once (this lesson's three extra Python packages, pinned in [`requirements.txt`](requirements.txt)), then `make test` from inside this folder; `make java` for both Spring Boot modules.

Part of [OWASP Top 10](../). Builds on [A01 Broken Access Control](../a01-broken-access-control/) (there the client chose the object; here the client writes part of the query) and [A04 Cryptographic Failures](../a04-cryptographic-failures/) (the leaked `password_hash` column below is why hashing matters; it is plain SHA-256 here only to keep the SQL short, and a real table needs Argon2id or bcrypt). Related in engineering-tutorials: [database security, roles and row-level security](https://github.com/ani27051982/engineering-tutorials/tree/main/databases/sql/security) (least privilege limits what an injected query can reach) and [Spring Boot 4](https://github.com/ani27051982/engineering-tutorials/tree/main/spring/spring-boot/spring-boot-4).

![A05 architecture: payloads on the left (SQL UNION, admin'--, a pg_sleep probe; a shell separator; a template probe with both Jinja2 and SpEL syntax; a * password for LDAP) reach the vulnerable app, which builds strings: the users table is dumped, the login is bypassed, PostgreSQL sleeps 2 s, INJECTED-42 comes back from the shell, the template evaluates 49 and then runs a shell command, and (userPassword=*) matches anyone. The fixed app passes data beside code: placeholders, an argv with a host name grammar, a constant template with the name as a variable, and an escaped lookup followed by a bind.](docs/architecture.png)

*Rendered by [`tools/render_diagrams.py`](../../../tools/render_diagrams.py) from [`docs/architecture.yaml`](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  P[payloads] --> V[vulnerable: input glued into code]
  V --> SQL1["SQL: f-string / + concatenation"]
  V --> SH1["shell=True / sh -c"]
  V --> T1["Template(user text)"]
  V --> L1["(&(uid=u)(userPassword=p))"]
  P --> F[fixed: input passed beside code]
  F --> SQL2["placeholders ? / %s"]
  F --> SH2["argv + host name grammar"]
  F --> T2["constant template + variable"]
  F --> L2["escaped lookup, then bind"]
```

## The problem

An interpreter (a SQL engine, a shell, a template engine, an LDAP server) cannot tell which part of its input the programmer wrote and which part the user typed, once the two are concatenated into one string. Everything below is the same mistake in four languages ([`golden/attack_matrix.json`](tests/regression/golden/attack_matrix.json)):

| Interpreter | Payload | Vulnerable result | Fixed result |
|---|---|---|---|
| SQL, `GET /api/products?category=` | `' UNION SELECT id, username \|\| ':' \|\| password_hash, 0 FROM users--` | every user name and password hash in the product list (SQLite, H2 and PostgreSQL) | `[]`: no product has that category |
| SQL, `POST /api/login` | user name `admin'--` | logged in as admin, password never checked | 401 |
| SQL, PostgreSQL only | `' \|\| (SELECT '' FROM pg_sleep(2)) \|\| '` | the request takes at least 2 s: a yes/no oracle that reads the database bit by bit with no output at all | fast, `[]` |
| Shell, `GET /api/tools/lookup?host=` | `localhost; echo INJECTED-$((6*7))` | `INJECTED-42` in the output | 400 and a `security_event` line |
| Template, `POST /api/greeting` | `{{7*7}}#{7*7}` | Python `Hello 49#{7*7}!`, Java `Hello {{7*7}}49!`; then `SSTI-42` from a shell command (Jinja2 globals, SpEL `T(java.lang.Runtime)`) | `Hello {{7*7}}#{7*7}!` |
| LDAP, `POST /api/ldap/login` | password `*` | logged in as admin: `(userPassword=*)` is a presence test | 401 |

The vulnerable apps also hand the database error back to the client (`query failed: ...`), which turns guessing a query's shape into reading it.

## When to use it and when not to

**The rule applies whenever** input reaches anything that parses: SQL, NoSQL query documents, shells and `exec`, template engines, expression languages (SpEL, OGNL, EL), LDAP and XPath filters, log formats, HTTP headers. Pass the input as **data** through the interpreter's own channel for data:

| Interpreter | Data channel | Not a data channel |
|---|---|---|
| SQL | bind parameters (`?`, `%s`, `:name`) | string formatting, "escaping" by hand, stored procedures that concatenate inside |
| Processes | an argument vector, no shell | `shell=True`, `sh -c`, `Runtime.exec(String)` |
| Templates | a constant template plus variables, sandboxed, autoescaped | `from_string(user_text)`, `parseExpression(user_text)` |
| LDAP | RFC 4515 escaping (`escape_filter_chars`, `Filter.createEqualityFilter`) for lookups, a **bind** for passwords | filter strings, comparing `userPassword` in a filter |

**Not enough on their own**

- Input validation. The host name grammar in the fixed lookup is a second layer for the one place a value must be a host name; the argv is the fix. A category name or a greeting has no grammar to validate against.
- Blocklists (`'`, `;`, `--`). Every interpreter has more syntax than the list; `$((...))`, `||`, `#{}` and `*` above are not on most lists.
- ORMs, when they offer a raw-SQL escape hatch and someone formats a string into it.

## Requirements

**Functional (checked by the tests)**

- Five attacks (UNION, login bypass, command, template, LDAP) succeed against both vulnerable apps and fail against both fixed apps, on SQLite/H2 in-process and on PostgreSQL 18.
- The time-based probe takes at least 2 s on the vulnerable apps and less than 1.5 s on the fixed apps (PostgreSQL, Python over HTTP and Java with Testcontainers).
- Template injection reaches the operating system on both vulnerable apps (`SSTI-42`) and returns the payload as text on both fixed apps, HTML-escaped (`Hello &lt;b&gt;Ann&lt;/b&gt;!`).
- The fixed LDAP login escapes the user name, refuses an empty password (an unauthenticated bind, below), and lets the directory check the password with a bind.
- Honest requests still work: categories, logins with the real password, `localhost` lookups, LDAP logins.

**Non-functional**

- No real credentials: the test users' passwords are labelled test values; the PostgreSQL password is `dev-only-not-a-secret` inside a container the test starts and removes.
- Python unit and regression tests in about 1 s, 98% line coverage (the PostgreSQL branch of the shared backend runs only in integration); Java modules at least 90%; the PostgreSQL integration test in about 5 s once the image is present.

## How it works

**1. SQL.** The only difference is where the value goes:

```python
# vulnerable                                                             # fixed
db.query(f"SELECT id, name, price_eur FROM products WHERE category = '{category}'")
db.query(f"SELECT id, name, price_eur FROM products WHERE category = {m}", (category,))   # m is ? or %s
```

```java
jdbc.query("SELECT ... WHERE category = '" + category + "'", mapper);            // vulnerable
jdbc.query("SELECT ... WHERE category = ?", mapper, category);                    // fixed
```

With a placeholder the driver sends the statement and the value separately (PostgreSQL's extended protocol: `Parse`, then `Bind`), so the value is never parsed as SQL, whatever it contains. The time-based probe works because the vulnerable statement becomes `WHERE category = '' || (SELECT '' FROM pg_sleep(2)) || ''`: valid SQL that does nothing visible except take two seconds. Real tools (sqlmap) turn that into a binary search over any value in the database.

**2. Shell.** No shell means no shell syntax:

```python
subprocess.run(f"getent hosts {host}", shell=True)                 # vulnerable: ; | $() `` all work
if not HOSTNAME.fullmatch(host): raise HTTPException(400, ...)     # fixed: a host name, by the DNS grammar,
subprocess.run(["getent", "hosts", host])                          #        passed as one argument
```

```java
new ProcessBuilder("sh", "-c", "getent hosts " + host)            // vulnerable
new ProcessBuilder("getent", "hosts", host)                         // fixed, after HOSTNAME.matcher(host).matches()
```

The grammar also stops argument injection (`-oProxyCommand=...`), which an argv alone does not: a value starting with `-` is still an option to the program.

Both services stop a lookup that takes longer than 10 seconds. In Java that takes more than `waitFor(10, SECONDS)`: the method returns `false` and leaves the program running, and the read that follows would wait for it without a limit. The fixed service reads on a second thread, stops waiting at the limit and kills the process.

**3. Templates.** The vulnerable code makes the user's text the template; the fixed code keeps the template constant and passes the name as a variable:

```python
Environment().from_string("Hello " + body.name + "!").render()                  # vulnerable
SandboxedEnvironment(autoescape=True).from_string("Hello {{ name }}!")          # fixed, compiled once
GREETING.render(name=body.name)
```

```java
parser.parseExpression("Hello " + name + "!", new TemplateParserContext())
      .getValue(new StandardEvaluationContext());                               // vulnerable: T(...) reaches any class
SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
ctx.setVariable("name", HtmlUtils.htmlEscape(name));
GREETING.getValue(ctx);                                                          // fixed: "Hello #{#name}!" parsed once
```

`StandardEvaluationContext` allows type references, constructors and bean references, which is why `T(java.lang.Runtime).getRuntime().exec(...)` works; `SimpleEvaluationContext` allows none of them.

**4. LDAP.** Two fixes in one: escape the lookup, and stop checking passwords with a filter at all:

```python
with ldap_lock:
    ldap.search(BASE_DN, f"(uid={escape_filter_chars(body.username)})")          # '*' becomes '\2a'
    found = [(e.entry_dn, str(e.uid)) for e in ldap.entries]
if len(found) != 1 or not body.password: raise HTTPException(401, ...)
Connection(server, user=found[0][0], password=body.password).bind()               # the directory decides
```

```java
conn.search(BASE_DN, SearchScope.SUB, Filter.createEqualityFilter("uid", username), "uid");
user.bind(found.getSearchEntries().get(0).getDN(), password);                     // LDAPException -> 401
```

An empty password needs its own check. RFC 4513 (section 5.1.2) calls a bind with a name and no password an *unauthenticated bind*: a directory that allows it answers "success" without checking anything, and an application that only looks at "success" logs the caller in.

The Python service searches with one shared connection, and ldap3 keeps the last result on the connection object. Read after a second request's search, `ldap.entries[0]` is the other request's user: alice could sign in with her own password and be answered as admin. The result is therefore copied under a lock before anything else uses the connection. The Java service opens a connection per login.

The same holds for the SQL connection. `sqlite3` reuses the prepared statement for the same SQL text, so two parallel logins on one connection mixed their parameters and rows, and a wrong password could come back with the row of `admin`. `Database.query` runs the statement and reads all rows under one lock. The Java service takes a connection from a pool per query.

## Run it

| Target | What it does |
|---|---|
| `make setup` | install `jinja2`, `ldap3`, `psycopg[binary]` at the pinned versions |
| `make test` | all Python tests; integration starts PostgreSQL in Docker |
| `make unit` / `make regression` / `make integration` | one level |
| `make golden` | rewrite the attack matrix after a deliberate change |
| `make java` | `mvn verify` for both modules; the PostgreSQL JUnit tests need Docker and are skipped without it |
| `make run-vulnerable` / `make run-fixed` | uvicorn on 127.0.0.1:8501 / 8502 (SQLite) |
| `make run-java-vulnerable` / `make run-java-fixed` | Spring Boot on 127.0.0.1:8503 / 8504 (H2) |

```bash
curl -s --get localhost:8501/api/products --data-urlencode "category=' UNION SELECT id, username || ':' || password_hash, 0 FROM users--"
curl -s --get localhost:8501/api/tools/lookup --data-urlencode 'host=localhost; echo INJECTED-$((6*7))'
curl -s localhost:8503/api/greeting -H 'Content-Type: application/json' -d '{"name":"#{7*7}"}'
```

## What the tests prove

| Test file | Level | What it proves |
|---|---|---|
| [`tests/unit/test_a05_exploits_unit.py`](tests/unit/test_a05_exploits_unit.py) | unit | 5 attacks x 2 apps on SQLite; the UNION leaks `admin` and `alice`; Jinja2 injection runs a shell command; database and filter errors leak on the vulnerable app; honest requests work on the fixed app; empty LDAP passwords are refused; two LDAP logins at once keep their own user, 4,000 parallel SQL queries their own rows; 9 host name grammar cases; the rejected host is logged |
| [`tests/regression/test_a05_regression.py`](tests/regression/test_a05_regression.py) | regression | the attack matrix (statuses, leaked users, rendered greetings) |
| [`tests/integration/test_a05_postgres.py`](tests/integration/test_a05_postgres.py) | integration | both uvicorn apps on PostgreSQL 18: same outcomes as the matrix; `pg_sleep(2)` takes at least 2 s only on the vulnerable app |
| [`vulnerable/java/.../A05VulnExploitTest.java`](vulnerable/java/src/test/java/dev/animesh/secobs/owasp/a05/vuln/A05VulnExploitTest.java) | JUnit (H2) | UNION, bypass, error leak, command injection, SpEL `49` and `SSTI-42`, LDAP `*` |
| [`fixed/java/.../A05FixedExploitTest.java`](fixed/java/src/test/java/dev/animesh/secobs/owasp/a05/fixed/A05FixedExploitTest.java) | JUnit (H2) | the same payloads are data; honest requests work; `security_event` on a rejected host; a program that hangs is stopped at the time limit |
| `A05VulnPostgresTest.java`, `A05FixedPostgresTest.java` | JUnit (Testcontainers) | UNION, bypass and the 2 s sleep on PostgreSQL 18, and their absence on the fixed app |

## Failure modes

| What breaks in production | How this lesson shows it | Fix |
|---|---|---|
| One concatenated query in a codebase of parameterised ones | `products` and `login` in the vulnerable apps | parameters everywhere; Semgrep/CodeQL rules for string-built SQL in CI; review raw-SQL escape hatches |
| Blind injection with nothing in the response | the `pg_sleep` probe: 2 s versus milliseconds | parameters (the only fix); statement timeouts and query-latency alerts make it noisy |
| The database account can read everything | the UNION reads `users` from a product search | least privilege per service, row-level security, no `SELECT` on credential tables for the API role |
| A shell for convenience | `sh -c` turns `;` into a second command | argv, no shell; validate values that become arguments; `--` before positional arguments where the tool supports it |
| User text compiled as a template or expression | Jinja2 and SpEL both reach the OS | constant templates, variables for data, sandboxed or restricted evaluation contexts |
| Password checks in a directory query | `(userPassword=*)` | bind as the user; refuse empty passwords (unauthenticated bind); never read a result from a connection another request can use |
| Errors that echo the interpreter's message | `query failed: ...` on the vulnerable apps | generic errors with a correlation id ([A02](../a02-security-misconfiguration/)) |

## Real-world notes

- **Make the safe call the easy call.** Teams that stamp out injection do it with APIs that have no string form: query builders, `jdbc.query(sql, mapper, args...)`, `subprocess.run(list)`, template files instead of strings, and a lint rule that fails the build on the others.
- **Dynamic identifiers are the remaining hard case.** Placeholders bind values, not table or column names; a sort column or table name from the request must come from an allowlist mapped in code (`{"price": "price_eur"}`), never from the request text.
- **Defence in depth still matters.** A read-only database role, row-level security and a statement timeout do not stop injection, but they decide whether it leaks one table or the whole database, and whether a blind probe can run for hours.
- **Detection.** WAF rules and RASP catch the noisy probes (`UNION SELECT`, `'--`, `$(`), and database logs show statement shapes that the application never sends; the `security_event` lines here are the application-side version of that signal.
