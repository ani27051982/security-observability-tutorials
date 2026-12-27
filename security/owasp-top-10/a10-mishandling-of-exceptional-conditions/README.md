# A10 Mishandling of Exceptional Conditions: an auth check that fails open, errors that leak secrets, a pool drained by errors and a half-committed transfer

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, httpx 0.29, SQLite) and Java 21 (Spring Boot 4.2.1, `java.net.http`,
> JdbcTemplate with H2, `@Transactional`). A10 is new in the 2025 list: it is about what code does
> when something it depends on goes wrong. Run `make test` from this folder (Python), `make java`.

Part of [OWASP Top 10:2025](../README.md). Previous: [A09 Security Logging and Alerting Failures](../a09-security-logging-and-alerting-failures/).
Related in engineering-tutorials: [circuit-breaker](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/circuit-breaker)
(what to do while a dependency is down), [bulkhead](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/bulkhead)
(bounded pools that one failure cannot drain), [retry-backoff](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/retry-backoff)
(`Retry-After` and how clients should honour it), [transactional-outbox](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/transactional-outbox)
(keeping a database change and a message consistent).

![Four failures on the left (introspection down or slow, an unhandled exception, malformed requests, a failing credit) lead in the vulnerable service to fail open, a leaked message and trace, a slot never released and a committed debit; the fixed service fails closed, returns a generic error with an incident id, releases in finally and rolls back](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py`.*

```mermaid
flowchart TD
  R[GET /reports/7, expired token] --> I{introspection call}
  I -->|"active: false"| D401[401 on both]
  I -->|"exception: refused, timeout, HTML, 500"| E{error path}
  E -->|vulnerable: except Exception, active = True| OK[200 + revenue figures]
  E -->|fixed: deny| D503[503 Retry-After: 5]
  I -->|"reply without active"| M{missing field}
  M -->|"vulnerable: get('active', True)"| OK
  M -->|"fixed: active is True?"| D401
```

## The problem

Happy paths get designed, reviewed and tested; error paths get written at the end, often as a
`catch (Exception e)` whose job is to make the error go away. That is where this category lives.
Measured on this lesson's two services:

| Condition | Vulnerable | Fixed |
|---|---|---|
| Introspection service stopped (real process killed), expired token | **200**, report returned | 503 `Retry-After: 5` |
| Introspection answers after 3 s | **200** after 2 s (timeout, then fail open) | 503 after 0.5 s |
| Introspection answers HTML / 500 / JSON without `active` | **200** | 503 / 503 / 401 |
| `POST /imports {}` raises with the DSN in the message | 500 body holds `dev-only-not-a-secret@db.internal:5432` and the traceback with source lines | `{"error": "internal error", "incident_id": "..."}`; the same id and the full exception are in the server log |
| 5 x `GET /render/abc` | 5 slots leaked; **every** following render is 503 for every user | 422 each, slots back to 0 (50 in a row tested) |
| Transfer 300 from alice to an unknown account | **alice 700, bob 1000**: 300 vanished | 404, alice 1000, bob 1000 |
| Credit fails with a database error (injected) | n/a | 500, `BEGIN, UPDATE, UPDATE, ROLLBACK`, balances unchanged |

Recorded in [tests/regression/golden/outcomes.json](tests/regression/golden/outcomes.json).

## When to use it and when not to

**Fail closed** for every security decision: authentication, authorization, signature checks,
input validation, rate limits whose purpose is abuse prevention. An outage of the authorization
service is an availability incident; failing open turns it into a breach.

**Fail open is a legitimate choice** for non-security features (recommendations, a feature flag
service, analytics): serve a default rather than an error. Make it a decision recorded next to
the code, never the side effect of a broad `catch`. Some teams fail open deliberately on a cached
*positive* decision for a short time (a token introspected as active a minute ago); that is a
bounded, explicit policy, not `except: allow`.

## Requirements

Functional (Python and Java tests):

- `/reports/{id}`, however its path is spelled (`/%72eports/7`), passes only when the introspection reply is a JSON object with `"active": true`
  (boolean); connection errors, timeouts (0.5 s for the whole call), non-2xx and non-JSON replies are 503 with
  `Retry-After: 5`; `"active": false`, a missing field or `"false"` as a string are 401.
- Unhandled exceptions return `{"error": "internal error", "incident_id": <uuid>}`; the log line
  with that id carries the exception and its message. A malformed request (an id that is not a number, a body that is
  not JSON) is a 4xx, not an incident.
- A renderer slot is released on every path; malformed ids are 422; a genuinely full pool is 503.
- A transfer commits both updates or neither: unknown source or target (404), insufficient funds
  (409, via `CHECK (balance >= 0)`), non-positive amounts (422) and unexpected database errors
  (500) all leave balances unchanged.

Non-functional: the vulnerable service binds to 127.0.0.1 and only tests run it; the integration
test uses a real introspection process and stops it, no mocks.

## How it works

### 1. Fail open vs fail closed

```python
# vulnerable/python/owasp_a10_vuln/app.py
try:
    reply = (await client.post(auth_url, data={"token": token})).json()
    active = reply.get("active", True)            # no field, no problem
except Exception as e:                            # down, timeout, garbage
    log.warning("introspection failed (%s), allowing request", e)
    active = True

# fixed/python/owasp_a10_fixed/app.py
try:
    async with asyncio.timeout(0.5), httpx.AsyncClient(transport=transport, timeout=0.5) as client:
        response = await client.post(auth_url, data={"token": token})
        response.raise_for_status()
        reply = response.json()
except (httpx.HTTPError, TimeoutError, ValueError) as e:
    raise HTTPException(503, "authorization unavailable", headers={"Retry-After": "5"}) from None
if not isinstance(reply, dict) or reply.get("active") is not True:   # only an explicit yes is a yes
    raise HTTPException(401, "token is not active")
```

The Java filter is the same decision in `OncePerRequestFilter.doFilterInternal`: the vulnerable one
`catch (Exception e) { active = true; }`, the fixed one catches `IOException | JacksonException`
and `InterruptedException` (restoring the interrupt flag) and sends 503, and compares with
`Boolean.TRUE.equals(reply.get("active"))`. The JUnit tests run a real JDK `HttpServer` as the
introspection service in eight modes, including one that drops the connection without answering.

**A timeout is only a limit if it covers the whole call.** httpx's `timeout=0.5` allows 0.5 s for *each* read, and on
JDK 21 `HttpRequest.timeout` stops counting when the reply's headers arrive. A dependency that sends one byte every
0.2 s passes both and holds the request for as long as it likes. The fixed services put one limit around everything:
`asyncio.timeout` in Python, `sendAsync(...).get(500 ms)` in Java.

**The check must see the path that the router sees.** A filter that skips every path that does not start with
`/reports/` looks right, but `getRequestURI()` returns the text as it was sent. `GET /%72eports/7` and
`GET /reports;x=1/7` do not start with `/reports/`, Spring still routes both to the report, and the filter let them
through without a token. The fixed filter asks the same `PathPattern` matcher that Spring MVC uses; Spring Security's
`requestMatchers` do this for you. FastAPI has no such gap here, because the check is called inside the endpoint.

### 2. What an exception tells the client

The vulnerable handler is what many frameworks do in debug mode and what teams copy into production
"to make support easier": `{"error": str(exc), "type": ..., "trace": traceback.format_exc()}`. Here
the message carries a connection string; in real incidents it carries SQL with table names, internal
host names, file paths, library versions (a free vulnerability map) and sometimes tokens. The fix
splits the audiences:

```python
incident = str(uuid.uuid4())
log.error("incident %s on %s %s", incident, request.method, request.url.path, exc_info=exc)
return JSONResponse(status_code=500, content={"error": "internal error", "incident_id": incident})
```

The test asserts both halves: the client body has two keys and no secret; the captured log record
with that incident id has the exception whose message contains the DSN.

### 3. Resource cleanup on the error path

```python
pool.acquire()
try:
    return {"id": int(report_id), "pages": 3}
except ValueError:
    raise HTTPException(422, "report id must be a number") from None
finally:
    pool.release()            # on every path, including the ones nobody tested
```

In the vulnerable version `int("abc")` raises between `acquire()` and `release()`. Five requests
from one client are enough to make the service answer 503 to everyone, a denial of service that
needs no volume at all. The same bug appears with database connections, file handles, locks and
semaphores; `with`/`async with` in Python and `try`-with-resources or `finally` in Java make it
structurally impossible.

### 4. Partial transactions

```python
db.execute("BEGIN IMMEDIATE")
try:
    ...debit..., ...credit...           # 404 if either account is unknown
    db.execute("COMMIT")
except sqlite3.IntegrityError:          # CHECK (balance >= 0)
    db.execute("ROLLBACK"); raise HTTPException(409, "insufficient funds") from None
except BaseException:
    db.execute("ROLLBACK"); raise       # any failure, expected or not
```

In Java the whole method is `@Transactional` (`Bank.transfer`), which rolls back on any
`RuntimeException`; a `@MockitoSpyBean JdbcTemplate` makes the credit throw
`TransientDataAccessResourceException` and the test checks that alice still has 1000. Note what
`@Transactional` does **not** cover by default: checked exceptions (they commit unless you add
`rollbackFor`) and calls from inside the same class (no proxy).

## Run it

```bash
make test             # Python unit, regression and integration
make unit             # in-process with an httpx MockTransport for every introspection failure mode
make integration      # real introspection process: slow, then stopped; ~12 s
make java             # JUnit with a JDK HttpServer as the introspection service, H2 transactions
make run-vulnerable   # http://127.0.0.1:8610 (A10_AUTH_URL points at the introspection service)
```

## What the tests prove

| Test file | Level | Proves |
|---|---|---|
| `tests/unit/test_a10_exceptional_conditions_unit.py` | unit | 5 failure modes let an expired token in on vulnerable and are 503/401 on fixed, plus a real closed port and a service that drips its reply; a malformed request is a 422; leaked DSN and traceback vs incident id with the details in the log; pool drained by 5 errors vs 50 errors and still healthy; lost 300 vs rollback for unknown accounts, insufficient funds and an injected disk error; balances read during 500 transfers are never half done |
| `tests/regression/test_a10_outcomes_regression.py` | regression | the outcome table matches `golden/outcomes.json` |
| `tests/integration/test_a10_dependency_failure_integration.py` | integration | both services under uvicorn against a real introspection process: normal (200/401), stopped (200 vs 503), 3 s slow (200 vs 503) |
| `vulnerable/java/.../ExceptionalExploitTest.java` | JUnit | fail open in 5 stub modes, leaked DSN and stack trace, pool exhaustion, lost money |
| `fixed/java/.../ExceptionalDefenceTest.java` | JUnit | fail closed within 5 s even for a dependency that answers after 10 s or drips for 23 s, 7 spellings of the path without a token, interrupted thread denied, incident id in body and log, slots released, 4 rollback cases plus an injected database error |

## Failure modes

| What breaks in production | How it shows up | Fix |
|---|---|---|
| `catch (Exception e)` around a security check | auth outage = open door | catch narrowly, deny by default, alert on the 503 rate |
| Defaults that allow: `reply.get("active", True)`, Java `reply.getOrDefault("active", true)`, or a negative flag such as `Boolean.parseBoolean(revoked)`, which is `false` for `null` | a schema change upstream drops or renames the field and everyone gets access | allow only on the exact expected value (`Boolean.TRUE.equals(active)`); a missing field denies |
| A security filter that compares the raw request path | `/%72eports/7` skips the check | match with the router's own matcher, or deny every path that is not listed as public |
| No timeout or a long one on a dependency | threads pile up, then the service dies with it | tight timeouts, a circuit breaker, `Retry-After` |
| Debug error pages in production | stack traces and secrets in responses | generic body + incident id; check it with a test like this one |
| Cleanup only on the happy path | slow leak, then a total outage triggered by bad input | `with`, `try`-with-resources, `finally` |
| Multi-step writes without a transaction | money, stock or state lost on the first unexpected error | one transaction; outbox or saga across services |
| `@Transactional` on a method that throws checked exceptions | partial commit despite the annotation | `rollbackFor = Exception.class` or unchecked exceptions |

## Real-world notes

- OWASP added A10 in 2025 to collect CWEs about improper error handling, unchecked return values,
  fail-open logic and uncaught exceptions; several high-profile authorization bypasses were exactly
  "the policy engine timed out and the gateway allowed the request".
- API gateways and service meshes expose this as configuration (for example Envoy's external
  authorization filter has `failure_mode_allow`); its default is to deny, and turning it on is a
  security decision.
- Chaos testing of dependencies (kill the auth service, add 3 s of latency) is the integration test
  of this lesson at scale; run it in staging and assert on status codes, not just on "no crash".
- Error budgets and alerts should count 503s from fail-closed paths: they are the visible cost of
  doing the right thing, and they tell you when the dependency needs attention ([A09](../a09-security-logging-and-alerting-failures/)).
- RFC 9457 (problem details) is a good shape for client-facing errors; put the incident id in it and
  nothing that only the server should know.
