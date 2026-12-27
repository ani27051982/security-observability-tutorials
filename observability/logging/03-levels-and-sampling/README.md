# Log levels and sampling: 15x fewer bytes, every failure still complete

Author: Animesh Kumar Dubey

> Python 3.13 with structlog 26.1 and the standard `logging` module; Java 21 with Spring Boot 4.2.1
> (`LoggingSystem`, a Logback `TurboFilter`). No containers: the integration test runs the real uvicorn process.
> `make test` from this folder, `make java` for the Java tests, `make cost` for the cost table.

Builds on [01-structured-json-logs](../01-structured-json-logs/) and [02-trace-ids-in-every-line](../02-trace-ids-in-every-line/)
(sampling decides by trace id). Next: [04-pii-redaction](../04-pii-redaction/). Related in engineering-tutorials:
[log aggregation](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/logaggregation)
and [feature flags](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/featureflags)
(a temporary log level is a flag with an expiry).

![Per line: a temporary level with a TTL and a rate limit on noisy events; per request: a buffer that keeps the request if it failed, was slow, or its trace id is in the 10% sample; output: whole requests only, and the same decision in every language](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)). Every number comes from
[tests/regression/golden/policy_cost.json](tests/regression/golden/policy_cost.json).*

```mermaid
flowchart LR
  L[log call] --> LV{level enabled?<br/>temporary DEBUG, TTL}
  LV -->|no| X[dropped]
  LV --> RL{noisy event over<br/>10 per second?}
  RL -->|yes| S[counted as suppressed]
  RL --> B[request buffer]
  B -->|request ends| D{failed or slow or<br/>keep_trace id, 10%}
  D -->|yes| O[all lines of the request]
  D -->|no| X
```

## The problem

Logs are usually the biggest line on an observability bill, because cost scales with traffic while their value does
not: the ten-thousandth `cache.miss` of the minute says nothing the first one did not. The obvious cuts each destroy
something. The regression test runs one workload through five policies: 10,000 requests at 1,000 per second, six
lines each (one of them from a hot loop that runs three times), 1% failures, 2% slow.

| policy | lines | GB / day at 1,000 rps | failed requests fully logged | kept requests that are complete |
|---|---|---|---|---|
| everything at INFO | 60,000 | **70.27** | 100 / 100 | 10,000 / 10,000 |
| WARN and above only | 100 | 0.13 | **0 / 100** | 0 / 100 |
| random 10% of lines | 6,031 | 7.07 | **0 / 100** | **5 / 4,711** |
| rate limit the noisy event | 30,109 | 36.74 | 100 / 100 | 10,000 / 10,000 |
| **sample whole requests** (+ rate limit) | **3,840** | **4.69** | **100 / 100** | **1,244 / 1,244** |

* **WARN-only** keeps the error line and nothing that explains it: which order, what the cache did, what came before.
* **Random per-line sampling** is the trap: it cuts volume by 10x and leaves 5 complete requests out of 4,711 that
  left any line at all. A partial request is worse than none, because it looks complete.
* **Sampling whole requests**, deciding at the end of the request and always keeping failures and slow ones, cuts
  volume 15x and loses nothing an on-call engineer needs. The rate limit then halves what remains.

And the other half of the problem: when you need more, you need it now, for one logger, without a deploy, and you
need it to go away by itself. A DEBUG override someone forgot is how a 70 GB/day service becomes a 120 GB/day one.

## When to use it and when not to

**Sample** high-volume request logs of services where the same code path runs thousands of times a minute.
**Rate-limit** named noisy events (retries, cache misses, validation warnings from one bad client).
**Temporary levels** belong in every service, behind authentication.

**Do not sample** audit logs, security events (logins, permission changes, admin actions) or anything a regulator
or an incident review may ask for: they are records, not diagnostics. Do not sample low-volume services; the
saving is noise and every line is evidence. Metrics (the [metrics](../../metrics/) section) are the right tool
for "how many": a counter is exact at any volume, while a sampled log can only estimate.

## Requirements

**Functional (unit tests)**

- `keep_trace(trace_id, rate)` keeps about `rate` of traces, always the same ones, and agrees with the Java
  version on every id in a shared golden file.
- The rate limit allows a burst, refills over time, never limits WARNING and above or events it was not told about,
  and reports how many lines it suppressed on the next line that gets through.
- The request buffer writes all of a request's lines or none: failed, crashed and slow requests always, others by
  sample; outside a request it passes lines through; past `max_records` it writes out early instead of growing, and
  the rest of that request follows unbuffered.
- A trace id that a caller sends is used only if it is 32 lower-case hex digits; anything else is replaced.
- `PUT /admin/loggers/{name}` needs the admin token (compared in constant time), validates the level and a TTL of at
  most an hour, and the override reverts by itself, back to the level it replaced.

**Non-functional (regression and integration tests)**

- The cost table above is a golden file: a change to the logging calls or the policies shows up as a diff in bytes.
- The real uvicorn process with `LOG_POLICY=sampled` keeps all 10 failures of 300 requests whole, keeps about 10%
  of the rest, and reverts a one-second DEBUG override on its own.

## How it works

**One decision per trace, the same in every language.** W3C trace context level 2 makes the rightmost 7 bytes of a
trace id random, so comparing them with a threshold is a fair coin that every service flips the same way
([sampling.py](python/logs_sampling/sampling.py), [Sampling.java](java/src/main/java/dev/animesh/secobs/logging/sampling/Sampling.java)):

```python
randomness = int(trace_id[-14:], 16)                 # 56 bits
return randomness < int(rate * (1 << RANDOMNESS_BITS))
```

```java
long randomness = Long.parseUnsignedLong(traceId.substring(traceId.length() - 14), 16);
return randomness < (long) (rate * (1L << RANDOMNESS_BITS));
```

`SamplingTest.decisionsMatchThePythonGoldenFile` reads `tests/regression/golden/sampling_decisions.json`, written by
Python, and checks all 200 decisions.

**Decide when the request ends.** `RequestBufferHandler` is a `logging.Handler` in front of the real one. Inside a
request it holds the records; at the end it writes them if the request failed, was slow, or was sampled:

```python
with buffer.request(trace_id):          # the middleware wraps every request
    return await call_next(request)
...
if buf.errored or slow or keep_trace(trace_id, self.rate):
    self._flush(buf)
```

The records were fully processed by structlog before buffering (timestamps, context fields), so writing them late
does not change their content.

A buffer can also lose lines, and the first version did, in four ways. A handler that raises logs no ERROR of its own, so
a crashed request was sampled out like a good one; now an exception marks it as failed. After an early write at
`max_records` the buffer went on collecting, and the end of the longest requests was dropped. A background task still
sees the request's buffer after the decision, and wrote its lines, errors included, into a buffer nobody reads. And
`x-trace-id: hello` made `keep_trace` raise at the end of the request: the caller got a 500 and the log got nothing.

**Rate-limit by event name, and say how much was dropped.** A token bucket per `(logger, event)` for the events in
`NOISY_EVENTS`; the next line that passes carries `"suppressed": 97`. In Java the same bucket is a Logback
[TurboFilter](java/src/main/java/dev/animesh/secobs/logging/sampling/RateLimitingTurboFilter.java), which runs before
the log event is even created, so a denied line costs almost nothing; it writes one `log.suppressed` line instead.
Logback's built-in `DuplicateMessageFilter` does a cruder version (a fixed number of repeats, ever).

**Temporary levels.** Python sets `logging.getLogger(name).setLevel(...)`; Java goes through Spring Boot's
`LoggingSystem`, the same API the actuator's `/actuator/loggers` endpoint uses
([TemporaryLevels.java](java/src/main/java/dev/animesh/secobs/logging/sampling/TemporaryLevels.java)). Both remember the
level they replaced and an expiry; every request calls `expire()` first and logs `log_level.reverted`.

## Run it

```bash
make cost                                           # the table above, in a few seconds
LOG_POLICY=sampled ADMIN_TOKEN=$(openssl rand -hex 16) make run-python
curl -s -XPUT localhost:8000/admin/loggers/shop.db -H "x-admin-token: $TOKEN" \
     -H 'content-type: application/json' -d '{"level":"DEBUG","ttl_seconds":600}'
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_levels_sampling_unit.py](tests/unit/test_levels_sampling_unit.py) | unit | `keep_trace` rate and determinism; rate-limit burst, refill, suppressed count, scope; whole-request buffering (error, crash, slow, sampled out, cap, a line after the end); a malformed trace id is replaced; levels expire to the original; the admin API's token, validation and revert |
| [test_levels_sampling_regression.py](tests/regression/test_levels_sampling_regression.py) | regression | the five-policy cost table ([policy_cost.json](tests/regression/golden/policy_cost.json)); 200 sampling decisions Java must match ([sampling_decisions.json](tests/regression/golden/sampling_decisions.json)) |
| [test_levels_sampling_integration.py](tests/integration/test_levels_sampling_integration.py) | integration | the real process keeps all failures whole, about 10% of successes, and reverts a 1-second DEBUG override |
| [SamplingTest.java](java/src/test/java/dev/animesh/secobs/logging/sampling/SamplingTest.java) | Java | the same decisions as Python; the TurboFilter passes 100 to 115 of 30,000 hot-loop lines in 10 s; suppressed count logged; temporary levels with token, TTL and revert |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Per-line random sampling | 5 of 4,711 requests complete | decide per request (or per trace), never per line |
| Rate limit on everything | `test_rate_limit_on_every_event_deletes_request_context`: under 25 of 1,000 `request.received` lines kept | limit named noisy events only |
| Services sample different traces | `decisionsMatchThePythonGoldenFile` | one function of the trace id, documented, tested across languages |
| A process dies with buffered lines | the buffer lives in memory until the request ends | cap per request (`max_records`), flush on shutdown, never buffer audit events |
| A hung request logs nothing until it ends | the buffer decides at the end | time-bound the buffer, or emit WARNING+ immediately |
| DEBUG left on | `test_temporary_levels_revert_by_themselves` | every override has a TTL; the maximum is an hour |
| Anyone can turn on DEBUG (and log secrets) | admin API returns 403 without the token | authenticate it; Spring's `/actuator/loggers` must be secured the same way |
| Silent loss | `suppressed` and `log.suppressed` lines | always report what was dropped; alert when it jumps |

## Real-world notes

- **Tail sampling of logs and traces together.** The OpenTelemetry Collector's `tail_sampling` processor does for
  traces what the request buffer does here, across services: it waits for the whole trace and keeps errors, slow
  traces and a share of the rest. Teams that run it often key their log sampling on the same decision.
- **Keep the decision visible.** Add the sample rate to kept lines (or to a resource attribute) so dashboards can
  multiply counts back up; or better, count with metrics and keep logs for the story.
- **Levels are a security control too.** DEBUG often logs request bodies, headers and SQL with parameters. The admin
  API that turns it on is a way to make a service log secrets, so it needs the same protection as any admin action
  and an audit line (`log_level.changed` is logged at WARNING for that reason). Lesson [04](../04-pii-redaction/)
  redacts what slips through anyway.
- **Budgets per team.** At scale, platforms enforce a daily log quota per service (Loki's per-tenant ingestion
  limits, Datadog's exclusion filters) and the sampling rate becomes a dial the owning team turns, not a code change.
