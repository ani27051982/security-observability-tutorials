# A09 Security Logging and Alerting Failures: forged log lines and silent attacks, then structured security events, Loki queries and a Prometheus alert that fires

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, prometheus-client 0.27) and Java 21 (Spring Boot 4.2.1 structured
> logging in ECS JSON, SLF4J key-value pairs). Containers: grafana/loki:3.7.11 and
> prom/prometheus:v3.17.0; alert rules unit-tested with `promtool` 3.17.0. Run `make test` from
> this folder (Python, needs Docker for the integration level), `make java`, `make rules`.

Part of [OWASP Top 10:2025](../README.md). Previous: [A08 Software and Data Integrity Failures](../a08-software-and-data-integrity-failures/).
Next: [A10 Mishandling of Exceptional Conditions](../a10-mishandling-of-exceptional-conditions/).
The events this lesson records are the ones [A07](../a07-authentication-failures/) produces
(failed logins, lockouts) and [A06](../a06-insecure-design/) should alert on (limits hit).

![The attacker's CRLF injection, failed-login burst and admin probing become JSON security events, a detector event and counters in the fixed service; Loki stores the events, Prometheus scrapes the counters and fires BruteForceSuspected](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py`.*

```mermaid
flowchart LR
  A[12 failed logins for alice] --> S[fixed service]
  S -->|"JSON line: event=authn_login_fail, user, source_ip, request_id"| L[(Loki)]
  S -->|"10 in 60 s: event=authn_brute_force_suspected"| L
  S -->|"/metrics: security_events_total{event}"| P[Prometheus]
  P -->|"increase(...authn_brute_force_suspected[5m]) > 0"| AL[BruteForceSuspected, severity page]
  AL -.runbook.-> L
```

## The problem

Breaches are found late: in Mandiant's investigations of 2025 the median attacker was inside for 14 days,
and only 52% of the victims found the first evidence themselves
([M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)). The usual reasons are in this
lesson's vulnerable service, measured by replaying one attack script (an injection attempt, 11
failed logins for alice, a correct login, two refused admin calls, one deletion):

| What a responder needs | Vulnerable log | Fixed events |
|---|---|---|
| Was there a successful admin login? | a line `INFO login succeeded for admin` that the **attacker wrote** via `\n` in a username | no `authn_login_success*` for admin; the injected text is one escaped `user` field |
| What passwords were tried? | **12 lines with `password=...`** (one character off the real one) | no password field exists |
| Who probed the admin API? | **0 lines** for 2 refused calls | 2 x `authz_fail` with user, resource, action, source_ip |
| Who deleted bob? | **0 lines** | `user_deleted` with user=admin, target=bob |
| Is this a brute force? | 11 identical lines, no counter | `authn_brute_force_suspected` (CRITICAL) at failure 10, `authn_login_successafterfail` with `previous_failures: 11` |
| Will anyone be paged? | no | `BruteForceSuspected` fires in Prometheus (integration test) |

Both outputs are golden files: [vulnerable_log.txt](tests/regression/golden/vulnerable_log.txt)
and [fixed_events.json](tests/regression/golden/fixed_events.json).

## When to use it and when not to

**Use** security events for every authentication decision, every authorization refusal, every
change of users, roles and permissions, and every business limit hit (A06). Use a fixed vocabulary
so detections are queries, not regexes; use counters for anything you want to alert on.

**Do not** log request bodies, headers or tokens "for debugging" (they hold passwords, cookies and
personal data), do not put usernames or IPs into metric labels (unbounded cardinality: the user
belongs in the log event, the count in the metric), and do not alert on single events that happen
all day (one failed login): alert on rates and on detector events, with a runbook.

## Requirements

Functional (Python and Java tests):

- One JSON object per line with `ts`, `level`, `service`, `event`, `request_id`; event names from
  the OWASP Logging Vocabulary; CR/LF in any field stays escaped inside that field (one event = one
  line); attacker-controlled strings are cut to 128 characters; no password is ever logged.
- `authz_fail` carries actor, resource and action; `user_deleted` carries actor and target.
- `X-Request-ID` is accepted only if it is a UUID, otherwise a new one is generated; it is echoed on every
  answer, also when the framework refuses the request (400, 404) or the handler crashes (500).
- A crash emits `sys_crash` with resource, method and the exception's type; its message is not logged as a field,
  because it can repeat what the caller sent.
- 10 failures for one account within 60 s emit exactly one `authn_brute_force_suspected`, also when they arrive
  at the same moment; a name without an account is an event but has no counter; 15
  failures at 10 s intervals emit none; the next success is `authn_login_successafterfail`.
- `/metrics` (Python) exposes `security_events_total{event}` with every event pre-initialised at 0.
- `alerts/security-alerts.yml`: `BruteForceSuspected`, `LoginFailureSpike` (>50 in 5 m for 2 m),
  `AuthorizationProbing` (>10 in 10 m), `SecurityTelemetryMissing` (no scrape for 5 m); all four
  have promtool unit tests.

Non-functional: Loki and Prometheus run in containers started by the tests and removed afterwards;
the integration level takes about 60 s.

## How it works

### 1. Log injection: data must not become structure

```python
# vulnerable: the username becomes part of the line format
log.info(f"login failed for {body.username} (password={body.password})")
```

A username of `mallory\n2026-01-01 00:00:00,000 INFO login succeeded for admin\n` produces three
lines, the middle one indistinguishable from a real success. Java's `log.info("login failed for " + c.username() ...)`
with the default Logback pattern does the same; the JUnit test finds the forged line in the console.
The fix is to never build a line from input:

```python
record = {"ts": ..., "level": ..., "event": event, "request_id": request_id, **{k: clean(v) for k, v in fields.items()}}
self.logger.info(json.dumps(record, ensure_ascii=True))     # "\n" in a value is written as the two characters \n
```

```java
// fixed/java: the message is a constant, the data are key-value pairs; Spring Boot renders ECS JSON
log.atLevel(level).addKeyValue("event.action", event).addKeyValue("request_id", requestId)
   .addKeyValue("user", clean(user)).log(event);
// application.properties: logging.structured.format.console=ecs
```

The Java output is a line such as
`{"@timestamp":"...","log":{"level":"WARN","logger":"security"},"service":{"name":"a09-fixed"},"message":"authn_login_fail","event":{"action":"authn_login_fail"},"request_id":"...","user":"mal\nx",...}`.

**A crash is an event too.** A request that crashes never reaches the line that would have logged the decision, so in
the first version it left no security event, and its 500 had no request id to search for. That was not only theory:
JSON can carry half a surrogate pair (`"\ud800"`), which UTF-8 refuses, so in Python a login for a real user with that
password ended in a 500, while an unknown user got a 401. Such guesses were invisible in the events and told which users
exist. It is now a wrong password like any other, and whatever still crashes leaves its trace:

```python
try:
    response = await call_next(request)
except Exception as exc:                     # the type only: a message can repeat what the caller sent
    sec.emit("sys_crash", request.state.request_id, resource=request.url.path, action=request.method,
             error=type(exc).__name__, source_ip=source(request))
    raise                                    # the server logs the traceback
```

Java does it in `RequestIdFilter`, which also sets the header before anything can fail. `sys_crash` is a name from the
same OWASP vocabulary and has its own counter; the alert rules below do not cover it.

### 2. A detector in the service and an alert in Prometheus

The service knows the user of each failure; Prometheus should not (cardinality). So the service
detects the per-user burst and emits one event, and Prometheus counts events by type:

```python
with self.counting:                                 # append and compare in one step
    window.append(self.clock())
    while window and window[0] <= self.clock() - BRUTE_FORCE_WINDOW:
        window.popleft()
    reached = len(window) == BRUTE_FORCE_THRESHOLD  # exactly once per burst
if reached:
    self.emit("authn_brute_force_suspected", ..., failures=10, window_seconds=60)
```

The lock is what makes "exactly once" true. Without it, failures 10 and 11 can both be appended before either thread
looks at the length; both then read 11, neither equals 10, and the burst never raises an alert. An attacker who sends
guesses in parallel would get that for free.

Only accounts that exist have a window. The attacker chooses the names, so a counter per name would let a script fill
the memory; every made-up name is still an `authn_login_fail` event, and `LoginFailureSpike` counts those.

```yaml
- alert: BruteForceSuspected
  expr: sum by (job) (increase(security_events_total{event="authn_brute_force_suspected"}[5m])) > 0
  labels: {severity: page}
  annotations:
    runbook: "Find the user and source_ip in the authn_brute_force_suspected events (LogQL: | json | event=\"authn_brute_force_suspected\")."
```

Pre-initialising every label value at 0 matters: `increase()` needs a sample before the first
event, otherwise the first attack after a restart produces a series that starts at 1 and never
"increases". The integration test shows the same effect from the other side: it waits until
Prometheus has scraped the target before attacking. `SecurityTelemetryMissing` covers the quietest
failure of all, a service whose telemetry stopped.

### 3. Querying in Loki

```logql
sum(count_over_time({app="a09-fixed"} | json | event="authn_login_fail" [10m]))       # 13
{app="a09-fixed"} | json | event="authn_brute_force_suspected" | user="alice"           # 1 line
{app="a09-vulnerable"} |= "login succeeded for admin"                                   # 1 line, forged
```

## Run it

```bash
make test          # Python unit, regression and integration (Docker: Loki, Prometheus)
make unit          # in-process, plus promtool on the rules when promtool is on PATH
make integration   # push both logs to Loki and query; Prometheus scrapes the service and fires the alert
make rules         # promtool check rules and promtool test rules
make java          # JUnit: forged line in the console vs ECS JSON events, detector, request ids
make run-fixed     # http://127.0.0.1:8609/metrics; the events go to the console, or to the file in A09_LOG_FILE
```

## What the tests prove

| Test file | Level | Proves |
|---|---|---|
| `tests/unit/test_a09_logging_unit.py` | unit | CRLF forges a line on vulnerable and stays in one field on fixed; truncation; passwords logged vs never; probing and deletion silent vs `authz_fail` and `user_deleted`; UUID-only request ids, also on the 500 of a crash; `sys_crash`; detector once per burst, also for parallel guesses, not for slow guessing; made-up names get no counter; counters; promtool check and test of the rules |
| `tests/regression/test_a09_event_stream_regression.py` | regression | the vulnerable log and the fixed event stream plus counters for one attack script match golden/ |
| `tests/integration/test_a09_loki_prometheus_integration.py` | integration | Loki 3.7.11: forged line found in the vulnerable stream, `| json` counts 13 failures and 1 burst event in the fixed one; Prometheus 3.17.0 scrapes the service and `BruteForceSuspected` fires with `severity=page` |
| `vulnerable/java/.../LoggingExploitTest.java` | JUnit | forged line and logged password in the Spring console; refused and successful deletions leave nothing |
| `fixed/java/.../RequestIdTest.java` | JUnit | over real HTTP: the id on 400, 404, 422 and 500 answers, `sys_crash` for a crash, a login without a field is 422 |
| `fixed/java/.../LoggingDefenceTest.java` | JUnit | ECS JSON events, CRLF kept in a field, truncation, no passwords, authz and deletion events, request ids, detector with an injected clock, no counter for made-up names |

## Failure modes

| What breaks in production | How it shows up | Fix |
|---|---|---|
| Events written only on the paths that were expected | a crashing request leaves no event and an answer without an id | emit in the middleware or filter, where every request passes, and rethrow |
| String formatting into a text log | forged lines, broken multi-line parsing in the SIEM | structured logs; encode, do not "strip newlines" by hand |
| Detector state per name the caller sends | memory grows with every made-up name | count per existing account, count the rest in total |
| Logging request bodies or auth headers | passwords and tokens in a system many people can read | log fields you chose; scrub at the collector as a second line |
| Username or IP as a metric label | millions of series, Prometheus out of memory | counts in metrics, identities in log events |
| Counter series created on first use | the first attack after a deploy does not alert | initialise label values at 0 |
| Alert on every failed login | alert fatigue, the real one is ignored | rates and detector events, `for:` clauses, a runbook link |
| Logs on the same host the attacker controls | logs deleted after the breach | ship immediately (Loki, a SIEM), append-only retention |
| Telemetry silently stops | "no alerts" looks like "no attacks" | `absent(up == 1)` alert (SecurityTelemetryMissing) |

## Real-world notes

- OWASP's Logging Vocabulary gives every team the same event names, which makes detections portable
  between services; ECS (Elastic) and OpenTelemetry semantic conventions do the same for field names.
- Spring Boot (3.4 and later) and most frameworks now render JSON logs natively; for Python,
  `structlog` or a JSON formatter on the standard library gives the same shape.
- Detection engineering keeps detections in version control with tests, exactly like
  `security-alerts.test.yml`: synthetic input series, expected alerts, run in CI.
- Correlation is what turns events into a story: a request id on the event, the access log and the
  trace (see the observability section of this repository) lets a responder go from "brute force on
  alice" to every request from that source in one query.
- Retention and access are security controls too: security events are usually kept for a year or
  more, outside the application's own account, readable by few.
