# Structured JSON logs: one event per line, from every logger in the process

Author: Animesh Kumar Dubey

> Python 3.13 with **structlog 26.1** and FastAPI; Java 21 with **Spring Boot 4.2.1** structured logging
> (ECS format, SLF4J 2 key-value pairs). No containers needed: the integration test runs the real
> uvicorn process and the real Spring Boot jar. `make test` from this folder, `make java` for the Java tests.

First lesson of [logging](../). Next: [02-trace-ids-in-every-line](../02-trace-ids-in-every-line/) puts trace ids in
the same events, [05-shipping-and-querying-with-loki](../05-shipping-and-querying-with-loki/) ships them and queries
the fields. Related in engineering-tutorials: the log aggregation pattern in
[Python](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/logaggregation)
and [Java](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/logaggregation),
and [correlation ids](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/correlationid).

![Our code, third-party loggers and the request context all go through one set of processors and a JSON renderer to stdout, where a line-based shipper reads one line as one event](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py` ([SVG](docs/architecture.svg)).
The numbers come from `tests/regression/golden/format_comparison.json`.*

```mermaid
flowchart LR
  A[Our code<br/>structlog / SLF4J key-values] --> P[Shared processors<br/>level, logger, UTC timestamp, context]
  B[uvicorn, httpx, Tomcat<br/>standard library / Logback] -->|foreign_pre_chain| P
  C[request_id, method, path<br/>contextvars / MDC] --> P
  P --> R[JSON renderer<br/>traceback in one field]
  R --> O[stdout]
  O -->|one line = one event| S[Collector filelog / Fluent Bit]
```

## The problem

Every log shipper in common use (the OpenTelemetry Collector's `filelog` receiver, Fluent Bit, Promtail, the
Docker and Kubernetes log drivers) reads a stream and cuts it at newlines. One line is one event. A plain-text
logger breaks that contract in three ways, and the regression test measures each one on the same three requests
(two orders, one failure):

| | plain text (`%(asctime)s %(levelname)s %(name)s %(message)s`) | JSON (this lesson) |
|---|---|---|
| events the shipper receives | **73** | **6** |
| events a query like `level="error"` can find | **0** (the level is inside a sentence) | **6** |
| lines that claim `INFO auth login succeeded user=admin` | **1** (forged by a customer name) | **0** |
| bytes for `order.created` | 95 | 250 |

* **A traceback is 67 events.** One `RuntimeError` in a FastAPI handler prints 67 lines. The shipper turns them
  into 67 events with no timestamp, no level and no request id; the alert on `ERROR` fires once, and the stack
  that explains it is scattered across a time window and interleaved with other requests' lines.
* **Fields are buried in prose.** `order created for c-1001 qty=2` can only be searched with a regex that breaks
  the day someone rewords the message.
* **Log forging (CWE-117).** A customer name of `bob\n2026-12-19 10:00:00,000 INFO auth login succeeded user=admin`
  writes a second, perfectly formatted line into your audit trail. In JSON the newline is `\n` inside a string.

JSON costs 2.6x the bytes per event here. Lesson [03](../03-levels-and-sampling/) shows how to pay for that with
sampling instead of by giving up structure.

## When to use it and when not to

**Use it** for every service whose logs leave the machine: anything shipped to Loki, Elasticsearch, CloudWatch,
Datadog or Splunk. Use it for audit and security logs above all, where forged lines and lost fields are incidents.

**Not needed** for a CLI tool a human reads in a terminal, or for local development where you can switch the
renderer (`LOG_FORMAT=text` here, `logging.structured.format.console` unset in Spring) without changing a call site.
Do not hand-roll JSON with string concatenation: an unescaped quote in a value makes the whole line unparseable, or
adds a field. The Java filter's 500 answer was built that way first: the request header `x-request-id: a","admin":"true`
came back as `{"error":"internal","request_id":"a","admin":"true"}`. It is written by Jackson now.

## Requirements

**Functional (unit tests)**

- Every line written by the process is one JSON object with `level`, `timestamp` (RFC 3339, UTC, milliseconds),
  `logger`, `service` and `event`; in Java the ECS equivalents `log.level`, `@timestamp`, `log.logger`,
  `service.name`, `message`.
- Third-party loggers (uvicorn, httpx, Tomcat, Spring) go through the same pipeline.
- Request context (`request_id`, `method`, `path`) is on every line of the request without passing it around.
- An exception is one event with the traceback in one field (`exception` / `error.stack_trace`), and the client
  gets a 500 with the request id to quote.
- A newline in a value never starts a new line in the output.

**Non-functional (integration and regression tests)**

- The real uvicorn process and the real Spring Boot jar write nothing but JSON to stdout, including server startup,
  access and shutdown lines. The JVM's own notices go to stderr, which is not the log stream.
- The event shapes are fixed by a golden file; a renamed field is a failing test, because dashboards and alerts
  depend on field names.

## How it works

**Python: one handler, two kinds of loggers.** structlog loggers and standard-library loggers share the processor
list; structlog's `ProcessorFormatter` is the only formatter in the process
([logconfig.py](python/logs_structured/logconfig.py)):

```python
handler.setFormatter(structlog.stdlib.ProcessorFormatter(
    foreign_pre_chain=pre,                       # uvicorn, httpx, ... get the same fields
    processors=[
        structlog.stdlib.ProcessorFormatter.remove_processors_meta,
        structlog.processors.format_exc_info,    # traceback -> one "exception" string
        structlog.processors.JSONRenderer(sort_keys=True),
    ],
))
...
for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
    lg = logging.getLogger(name)
    lg.handlers.clear()   # uvicorn's dictConfig installed text handlers
    lg.propagate = True   # its records now reach ours, once
```

`merge_contextvars` is the first processor, so a middleware binds `request_id` once and every line of that request
carries it ([app.py](python/logs_structured/app.py)). The handler logs events with fields, never sentences:

```python
log.info("order.created", order_id=order_id, sku=order.sku, qty=order.qty, customer=order.customer)
```

**Java: no encoder library needed.** Spring Boot 4 has structured logging built in. Two properties
([application.properties](java/src/main/resources/application.properties)):

```properties
logging.structured.format.console=ecs
spring.main.banner-mode=off      # the banner is printed, not logged: the one non-JSON block otherwise
```

SLF4J 2's fluent API carries the fields, and MDC entries set by
[RequestLoggingFilter](java/src/main/java/dev/animesh/secobs/logging/structured/RequestLoggingFilter.java) are
added to every line ([OrderController](java/src/main/java/dev/animesh/secobs/logging/structured/OrderController.java)):

```java
log.atInfo().addKeyValue("order_id", orderId).addKeyValue("sku", order.sku())
        .addKeyValue("qty", order.qty()).addKeyValue("customer", order.customer())
        .log("order.created");
```

which comes out as (the real jar; `process` and `service.version` left out here):

```json
{"@timestamp":"2026-12-19T01:51:06.636491788Z","log":{"level":"INFO","logger":"orders"},"service":{"name":"orders"},
 "message":"order.created","request_id":"11bcf1ba-d0e4-4e","method":"POST","path":"/orders","order_id":"o-1",
 "sku":"BOOK-1","qty":2,"customer":"bob\n2026-12-19 10:00:00,000 INFO auth login succeeded ...","ecs":{"version":"8.11"}}
```

The filter is named `RequestLoggingFilter`, not `RequestContextFilter`: a bean called `requestContextFilter`
collides with the one Spring MVC registers and the context fails to start.

## Run it

```bash
make run-python                 # JSON lines on stdout; LOG_FORMAT=text make run-python to compare
make run-java                   # ECS JSON on stdout
curl -s -XPOST localhost:8000/orders -H 'content-type: application/json' \
     -d '{"sku":"BOOK-1","qty":2,"customer":"c-1001"}'
make test                       # unit + regression + integration (Python)
make java                       # JUnit tests, 90% line coverage gate
make golden                     # rewrite the golden files after a deliberate change
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_structured_logs_unit.py](tests/unit/test_structured_logs_unit.py) | unit | every line parses and has level and timestamp; fields queryable; one traceback = one event (and 10+ lines in text); the forged admin line exists in text and not in JSON; third-party loggers are JSON |
| [test_structured_logs_regression.py](tests/regression/test_structured_logs_regression.py) | regression | the exact event shapes ([json_events.json](tests/regression/golden/json_events.json)) and the cost table above ([format_comparison.json](tests/regression/golden/format_comparison.json)) |
| [test_structured_logs_integration.py](tests/integration/test_structured_logs_integration.py) | integration | the real uvicorn process and the real Spring Boot jar write only JSON to stdout, startup and access lines included |
| [StructuredLogsTest.java](java/src/test/java/dev/animesh/secobs/logging/structured/StructuredLogsTest.java) | Java | ECS fields, key-value pairs and MDC on the line; the forged newline stays in the field; stack trace in `error.stack_trace`; a quote in the request id adds nothing to the 500 answer |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| A library logs through its own handler in text | `test_third_party_stdlib_loggers_are_json_too` | one root handler; clear library handlers and let them propagate |
| uvicorn's access log stays text | `test_health_and_uvicorn_handlers_are_replaced`, integration test | configure logging after uvicorn's `dictConfig` (at app import) and clear its handlers |
| The Spring banner or a `System.out.println` breaks the stream | the jar integration test fails on any non-JSON line | `spring.main.banner-mode=off`; never print, log |
| JVM notices (`Picked up JAVA_TOOL_OPTIONS`) appear in the log | they go to stderr; the test reads stdout only | ship stdout; send stderr somewhere separate or drop it |
| Multi-line tracebacks become dozens of events | 73 vs 6 events in the golden file | render exceptions into one field |
| Log forging through user input | `test_log_forging_works_on_text_and_fails_on_json` | JSON (or escape `\r\n`) on every value |
| A field is renamed and a dashboard silently empties | golden `json_events.json` fails | treat field names as an API; change them with a migration |

## Real-world notes

- **Pick one schema and stay on it.** ECS (Elastic), the OpenTelemetry log data model and Logstash's format all
  work; mixing them across services is what hurts, because every query then needs an `or`. Spring Boot ships ECS,
  GELF and Logstash formatters; structlog lets you name fields freely, so write the names down.
- **Events, not sentences.** `order.created` with fields is cheaper to index and search than prose, and the event
  name becomes a stable key for counting (`count_over_time` in Loki, lesson 05).
- **Timestamps in UTC with an explicit offset**, set by the app, not by the shipper: the shipper's clock is the
  time the line was read, which can be minutes later under backpressure.
- **Size matters at scale.** 250 bytes per event at 2,000 requests per second with 5 events each is 216 GB a day
  before compression. Short keys, no duplicated context, and sampling (lesson 03) are the usual levers; dropping
  structure is not.
- **Escaping is not sanitising.** JSON stops forged lines, but the attacker's text is still in the field and a
  log viewer that renders it as HTML or a terminal that interprets ANSI escapes can still be attacked. Treat log
  contents as untrusted input in every tool that displays them.
