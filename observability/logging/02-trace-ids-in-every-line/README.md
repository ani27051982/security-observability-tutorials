# Trace ids in every log line: across services, thread pools and unsampled traces

Author: Animesh Kumar Dubey

> Python 3.13 with structlog 26.1 and the **OpenTelemetry SDK 1.46**; Java 21 with Spring Boot 4.2.1 and the
> **OpenTelemetry Java SDK 1.68** (W3C trace context); **Jaeger 2.23.0** in the integration test.
> `make test` from this folder, `make java` for the Java tests.

Builds on [01-structured-json-logs](../01-structured-json-logs/) (the JSON pipeline). Next:
[05-shipping-and-querying-with-loki](../05-shipping-and-querying-with-loki/) queries logs by `trace_id`.
Related in engineering-tutorials: [distributed tracing](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/distributedtracing),
[correlation ids](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/correlationid)
and [log aggregation](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/logaggregation).

![checkout continues the caller's trace, injects traceparent into the payments call and copies the context into a thread pool; both services' log lines read trace_id and span_id from the current span; spans go to Jaeger and lines to a log store](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)). The numbers come from
`tests/regression/golden/correlation_rate.json`.*

```mermaid
flowchart LR
  U[caller<br/>traceparent 00-4bf9...-01] --> C[checkout server span]
  C -->|traceparent of the client span| P[payments server span]
  C -->|copy_context / Context.wrap| F[fraud.check on a pool]
  C & P & F -->|trace_id, span_id at write time| L[JSON log lines]
  C & P & F -->|OTLP/HTTP| J[Jaeger]
  L -->|search trace_id| J
```

## The problem

A request id tells you which lines belong to one request inside one service. An incident crosses services:
checkout calls payments, payments calls a bank, a thread pool does the fraud check. Without a shared id you
correlate by timestamp, and at 500 requests per second a one-second window holds 500 candidates.

The W3C trace context gives every request a 128-bit trace id that travels in the `traceparent` header, and
OpenTelemetry keeps the current span in a context variable. Putting both ids on every log line turns
"find the logs for this slow trace" into one equality query. Three things break it, and the tests measure each:

| | correlated lines (20 checkouts, 120 lines) | traces exported |
|---|---|---|
| context copied into the thread pool | **120 / 120** | 20 |
| naive `run_in_executor` / `Executors.newFixedThreadPool` | **100 / 120** | **40** (20 orphan `fraud.check` roots) |

* **Thread pools drop the context.** `loop.run_in_executor` does not copy `contextvars`; a Java executor does not
  copy thread-locals (OpenTelemetry's `Context` and SLF4J's MDC are both thread-local). The fraud check logs with a
  trace id, but of a new orphan trace, and without the request id: worse than no id, because it looks right.
* **Request ids stop at the service boundary** unless forwarded; trace ids do not, because propagation injects them.
* **Clearing context clobbers the caller.** `structlog.contextvars.clear_contextvars()` in a middleware wipes the
  caller's fields when a request is handled in-process (a test client, an ASGI sub-app): `checkout.completed` is then
  logged with the payments request id. `bound_contextvars()` restores them on exit (`test_clear_contextvars_clobbers_...`).

## When to use it and when not to

**Use it** in every service that takes requests or messages and already has, or will have, tracing. The ids cost
two fields per line and nothing at runtime.

**Think first** when nothing traces yet: a trace id with no traces behind it is still a perfect correlation id across
services (it is generated and propagated even when spans are not exported), so adopt the propagation and the log
fields first and the backend later. For batch jobs, start a span per unit of work (per file, per message), not one
for the whole run, or every line of a three-hour job shares one id.

## Requirements

**Functional (unit tests)**

- Every line written inside a span has `trace_id` (32 lower-case hex), `span_id` (16 hex) and `trace_sampled`;
  lines outside any span have none of them.
- An incoming `traceparent` is continued; without one a new trace starts; the response carries `x-trace-id`.
- Every request ends with one `request.completed` line and a status on its server span. A crashed request (or one
  cancelled at shutdown) has status 500, the stack trace and the same ids, and its answer carries `x-trace-id` too.
- The outgoing call injects `traceparent` of the client span, so the downstream server span is its child and the
  downstream service's lines carry the same trace id with their own span ids.
- Work handed to a thread pool keeps the trace id and the request id; the naive version measurably does not.
- An unsampled trace (`-00` flags) still puts its ids on every line, and exports no spans.

**Non-functional (integration and regression tests)**

- Two real processes export to a real Jaeger; every span id written in either service's log lines belongs to the
  trace named in the line, from the right service.
- The span each line was written in, and the correlation rate per pool mode, are fixed by golden files.

## How it works

**Read the ids when the line is written, not when the request starts.** Copying ids into a logging context at the
start of a request is the common approach and it is wrong for every line written inside a child span. Python does it
with a structlog processor ([telemetry.py](python/logs_trace_ids/telemetry.py)):

```python
def add_trace_ids(_logger, _method, event: dict) -> dict:
    ctx = trace.get_current_span().get_span_context()
    if ctx.is_valid:
        event["trace_id"] = format(ctx.trace_id, "032x")
        event["span_id"] = format(ctx.span_id, "016x")
        event["trace_sampled"] = ctx.trace_flags.sampled
    return event
```

Java does the same with a Spring Boot 4 structured-logging customizer, registered with
`logging.structured.json.customizer` ([TraceIdsJsonCustomizer](java/src/main/java/dev/animesh/secobs/logging/traceids/TraceIdsJsonCustomizer.java)):

```java
members.add("trace_id", () -> valid().map(SpanContext::getTraceId).orElse(null)).whenNotNull();
members.add("span_id", () -> valid().map(SpanContext::getSpanId).orElse(null)).whenNotNull();
```

The supplier runs on the thread that logs, so it sees `Span.current()` there. (With an async appender the line is
formatted on another thread; then the ids must be copied into the event first, which is what the MDC approach does.)

**Continue and inject.** The middleware / [TracingFilter](java/src/main/java/dev/animesh/secobs/logging/traceids/TracingFilter.java)
extracts the parent from the headers and keeps the server span current; the call to payments injects inside the
client span ([app.py](python/logs_trace_ids/app.py)):

```python
with tracer.start_as_current_span("POST /payments/charge", kind=SpanKind.CLIENT):
    propagate.inject(headers)   # traceparent: 00-<trace id>-<client span id>-01
    reply = await app.state.payments.post("/payments/charge", ..., headers=headers)
```

**Log the crash while its span is still current.** The first version wrote `request.completed` after `call_next`
(in Java after `chain.doFilter`). When a handler raises, that line is skipped: the request nobody can explain is the
one without a line, and its span had no status code (in Java it was not even marked as an error). The server does log
the traceback, but outside the middleware, when the span has ended, so that line has no trace id. Now a `finally`
writes the line, and the 500 carries the id a user can quote. Starlette builds that answer outside the middleware,
which is why the header is set in an exception handler; Tomcat keeps the header the filter set at the start:

```python
status, crash = 500, None                     # what the client gets when no response comes back
try:
    response = await call_next(request)
    ...
except BaseException as exc:                  # a cancelled request (shutdown) as well
    crash = exc
    raise
finally:
    span.set_attribute("http.response.status_code", status)
    ...log.error("request.completed", ..., status=status, error=type(crash).__name__, exc_info=crash)
```

**Carry the context into threads.** Python copies the whole `contextvars` context (span and structlog fields);
Java wraps the task with OpenTelemetry's `Context.current().wrap(...)` and a copy of the MDC
([CheckoutController](java/src/main/java/dev/animesh/secobs/logging/traceids/CheckoutController.java)):

```python
ctx = contextvars.copy_context()
return await loop.run_in_executor(POOL, ctx.run, fn, *args)
```

```java
Map<String, String> mdc = MDC.getCopyOfContextMap();
Runnable withContext = Context.current().wrap(task);
return () -> { MDC.setContextMap(mdc); try { withContext.run(); } finally { MDC.setContextMap(previous); } };
```

In a real Spring Boot service, `spring-boot-starter-opentelemetry` with Micrometer Tracing does this wiring for you
(`traceId`/`spanId` in the MDC); for threads you still ask for it: `spring.task.execution.propagate-context=true` puts a
`ContextPropagatingTaskDecorator` on Spring Boot's own executor, and an executor you create yourself needs one from you.
The lesson builds it by hand so the mechanism is visible and testable.

## Run it

```bash
make run-python                       # checkout and payments in one process on :8000
curl -si -XPOST 'localhost:8000/checkout?order_id=o-1' \
     -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'
make run-java                         # the same on :8080
PAYMENTS_URL=http://127.0.0.1:1 make run-python   # payments is down: a 500 with x-trace-id, and its line in the log
make test                             # unit, regression, and the Jaeger integration test (needs Docker)
make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_trace_ids_unit.py](tests/unit/test_trace_ids_unit.py) | unit | continuation from `traceparent`, parent/child spans across the payments call, the naive pool's orphan trace and missing request id, unsampled ids, no ids outside a span; a crashed and a cancelled request end with one line and an error span |
| [test_trace_ids_regression.py](tests/regression/test_trace_ids_regression.py) | regression | the span every line of one checkout was written in ([copy](tests/regression/golden/one_checkout_copy.json), [naive](tests/regression/golden/one_checkout_naive.json)); the correlation table above ([correlation_rate.json](tests/regression/golden/correlation_rate.json)) |
| [test_trace_ids_integration.py](tests/integration/test_trace_ids_integration.py) | integration | two uvicorn processes export to Jaeger 2.23; the trace id from a log line returns the trace, and every logged span id is in it, from the right service; with payments down, the id in the 500 finds the crash's line and its error span |
| [TraceIdsTest.java](java/src/test/java/dev/animesh/secobs/logging/traceids/TraceIdsTest.java) | Java | the same behaviours over real HTTP, the crash included (random port), spans checked with the SDK's in-memory exporter |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Executor or `run_in_executor` drops the context | 100 / 120 correlated lines, 40 traces instead of 20 | copy the context (`copy_context().run`, `Context.wrap`, `ContextPropagatingTaskDecorator`) |
| Ids copied once at request start | the payments line would show the server span of checkout | read the current span when the line is written |
| The line after `call_next` / `chain.doFilter` | a crashed request had no `request.completed` line and no status on its span | write it in a `finally`, with 500 and the stack trace |
| Middleware clears context variables | `test_clear_contextvars_clobbers_the_caller_and_bound_contextvars_restores_it` | `bound_contextvars` / restore on exit |
| Readiness probes create traces | the integration test filters `/healthz` lines | do not trace health checks (or sample them at 0) |
| Unsampled trace ids link to nothing | `trace_sampled: false` on the line | let the log UI hide the trace link when the flag is false |
| A proxy strips `traceparent` | downstream lines start a new trace | allow-list `traceparent`/`tracestate` in gateways and service meshes |
| Async appender formats on another thread | ids missing in Java with `AsyncAppender` | copy ids into the MDC/event before the hand-off |

## Real-world notes

- **Make the id clickable.** Grafana's Loki data source has *derived fields*: a regex on `trace_id` that turns it into
  a link to Tempo or Jaeger. Elastic and Datadog do the same with their own field names (`trace.id`, `dd.trace_id`).
  Agree on one field name per organisation.
- **Return the trace id to the client** (`x-trace-id` here; the W3C `traceresponse` header is a draft). A support
  ticket with that id is an exact lookup instead of a time-window search.
- **Head sampling decides at the root**, so with 1% sampling 99% of log lines point to traces that were never stored.
  Teams either sample traces at 100% in the Collector and drop later (tail sampling), or keep the flag on the line.
- **Trace ids are not secrets but are not inputs either.** Never accept an incoming trace id as an authorization
  or idempotency key; an attacker can send any `traceparent`. Some teams start a new trace at the edge and keep the
  caller's id as a link, so external callers cannot join or poison internal traces.
