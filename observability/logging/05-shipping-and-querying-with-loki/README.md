# Shipping logs to Loki through the Collector, and querying them without LogQL injection

Author: Animesh Kumar Dubey

> **Loki 3.7.11** (native OTLP ingestion), **OpenTelemetry Collector contrib 0.167.0** (`filelog` receiver,
> `otlphttp` exporter), Python 3.13 with structlog, Java 21 with Spring Boot 4.2.1 (ECS JSON to a file).
> `make test` from this folder (the integration test needs Docker), `make java`, `make stack` for a local stack.

Builds on [01-structured-json-logs](../01-structured-json-logs/) (JSON lines), [02-trace-ids-in-every-line](../02-trace-ids-in-every-line/)
(the `trace_id` field queried here) and [04-pii-redaction](../04-pii-redaction/) (redact before shipping). The metrics
side of the same stack is in [metrics](../../metrics/). Related in engineering-tutorials: the log aggregation pattern in
[Python](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/logaggregation)
and [Java](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/logaggregation).

![checkout-py and checkout-java write JSON files; the Collector's filelog receivers parse them and move service to service.name; the otlphttp exporter pushes to Loki, which indexes only service_name and keeps order_id and trace_id as structured metadata for LogQL](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  P[checkout-py<br/>logs/py-checkout.log] -->|tail| F[Collector filelog<br/>json_parser, severity, service.name]
  J[checkout-java<br/>logs/java-checkout.log] -->|tail| F
  F --> B[batch] --> E[otlphttp] -->|/otlp/v1/logs| L[(Loki 3.7<br/>label: service_name<br/>metadata: order_id, trace_id)]
  L --> Q[LogQL<br/>escaped values only]
```

## The problem

Shipping is where structured logs either stay useful or turn back into text, and querying is where a log store turns
into a data-exposure bug. Three things go wrong in practice:

* **Every field becomes a label.** Loki indexes label sets, not content: each distinct combination is a stream.
  `order_id` as a label means one stream per order (and Loki rejects pushes past its per-tenant stream limit). The
  lesson's Collector config promotes only `service.name`; Loki 3's OTLP endpoint stores the other attributes
  (`order_id`, `customer_id`, `trace_id`) as **structured metadata**: filterable in queries, never in the index. The
  integration test reads Loki's label list and finds `service_name` and none of the three.
* **The shipper loses the timestamp and level.** Without the `json_parser`'s `timestamp` and `severity` settings every
  line gets the time it was read and no level. Here both come from the line, so `detected_level` works across services.
* **LogQL injection.** A "show me my order's logs" feature that pastes the order id into the query can be turned against
  you. With `order_id = x" or customer_id=~".+` the filter becomes
  `customer_id="c-1" and order_id="x" or customer_id=~".+"`; `and` binds tighter than `or`, so customer **c-1 reads every
  customer's lines**. The integration test does exactly this against Loki: the naive query returns lines of `c-1` and
  `c-2`, the escaped query returns nothing, and the honest query returns c-1's one order.

## When to use it and when not to

**Use the Collector** when you have more than one service, more than one destination, or any need to transform
(redact, drop, enrich) on the way: it is vendor-neutral and the same agent handles metrics and traces. Promtail
reached its end of life in March 2026; Grafana Alloy (a Collector distribution) is its successor and uses the same pipeline ideas.

**Push OTLP from the SDK instead of tailing files** when you cannot read the process's output (serverless) or want logs
correlated by the SDK; keep files when you want logs to survive the shipper being down (the file is the buffer) and the
same pipeline for every language, which is why this lesson tails.

**Use labels only** for low-cardinality dimensions you select streams by: service, environment, cluster, namespace.

## Requirements

**Functional (unit tests)**

- `quote()` escapes `"`, `\`, newlines, tabs and control characters; names must match `[A-Za-z_][A-Za-z0-9_]*`;
  durations must look like `5m`.
- The safe builder keeps an injection attempt inside one string literal; the naive one is rewritten by it.
- The Collector config moves only `service.name` to the resource; it validates with the pinned Collector
  (`otelcol-contrib validate`, needs Docker).
- The client parses Loki's stream and vector answers.

**Non-functional (integration and regression tests)**

- Both services' lines arrive in Loki through the real Collector within 90 s; each service is one stream.
- `sum by (service_name, detected_level) (count_over_time(... | order_id!="" [30m]))` counts 2 errors and 3 infos per
  service; `| order_id="o-4"` and `| trace_id="..."` each find exactly one line.
- The injection reads other customers' lines with the naive query and none with the escaped one.
- The queries generated for hostile inputs are a golden file ([logql_queries.json](tests/regression/golden/logql_queries.json)).

## How it works

**The Collector maps the line onto the OTel log model** ([collector.yaml](collector/collector.yaml)):

```yaml
filelog/python:
  include: [/logs/py-*.log]
  operators:
    - type: json_parser
      timestamp: {parse_from: attributes.timestamp, layout_type: gotime, layout: "2006-01-02T15:04:05.999999999Z07:00"}
      severity: {parse_from: attributes.level}
    - {type: move, from: attributes.service, to: resource["service.name"]}   # the only index label
    - {type: move, from: attributes.event, to: body}
```

The Java receiver does the same from ECS names (`@timestamp`, `log.level`, `service.name`, `message`) and drops the
ECS bookkeeping (`process`, `ecs`). Loki's OTLP endpoint turns `service.name` into the `service_name` label and keeps
the remaining attributes as structured metadata.

**Every value is a literal** ([logql.py](python/logs_loki/logql.py), [LogQl.java](java/src/main/java/dev/animesh/secobs/logging/loki/LogQl.java)):

```python
def logs(stream, contains=None, **fields):
    query = selector(**stream)                      # {service_name="checkout-py"}
    ...
    for key, value in sorted(fields.items()):
        query += f" | {name(key)}={quote(value)}"   # separate stages: ANDed, never ORed
```

Each filter is its own pipeline stage, so even a value that somehow escaped could not `or` with the customer filter,
and `quote()` makes sure it cannot escape. The Java builder produces byte-identical strings (both tests assert the
same expected string for the attack input).

## Run it

```bash
make stack                      # Loki on :3100 and the Collector tailing ./logs
LOG_FILE=$PWD/logs/py-checkout.log LOKI_URL=http://127.0.0.1:3100 make run-python    # an absolute path: it runs in python/
curl 'localhost:8000/checkout?customer=c-1&order_id=o-1&fail=true'
curl -G localhost:3100/loki/api/v1/query_range --data-urlencode 'query={service_name="checkout-py"} | order_id="o-1"'
make stack-down
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_loki_unit.py](tests/unit/test_loki_unit.py) | unit | escaping, the naive vs safe query strings, name and duration checks, the Collector config's single label and its validity, the client's parsing, the app's fields |
| [test_loki_regression.py](tests/regression/test_loki_regression.py) | regression | naive and safe queries for seven hostile inputs; the shipped line's shape |
| [test_loki_integration.py](tests/integration/test_loki_integration.py) | integration | uvicorn and the jar write files, the Collector ships them, Loki answers: one stream per service, counts by level, one line by `order_id` and by `trace_id`, the injection reads c-2's lines only with the naive query |
| [LokiShippingTest.java](java/src/test/java/dev/animesh/secobs/logging/loki/LokiShippingTest.java) | Java | the same escaped strings as Python; ECS lines with the fields the Collector maps |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| A high-cardinality field as a label | `test_both_services_are_streams_and_fields_are_not_labels` | promote only service-level attributes; keep the rest as structured metadata |
| Counting every line of a file | Spring's startup lines are INFO too; the count filters `order_id!=""` | count business events by a field, not lines |
| Collector cannot read the files | it runs as the host user (`--user`), the folder is mode 755 | match the agent's user to the file owner (Kubernetes: read `/var/log/pods` as root or with group access) |
| LogQL injection | naive query returns c-2's lines | quote every value, separate stages, validate names |

## Real-world notes

- **Labels are a schema decision.** Teams standardise a handful (`service_name`, `deployment_environment`,
  `k8s_namespace_name`, `cluster`) and reject everything else at the Collector, because one team adding `user_id` as a
  label can exhaust a shared Loki's stream limits for everyone.
- **Structured metadata is new (Loki 3)** and is the answer to "I need to filter by trace id": no regex over the line,
  no label explosion. Older setups used `| json | trace_id="..."`, which parses every line of the stream.
- **Multi-tenancy** (`X-Scope-OrgID`) is Loki's real isolation boundary. Application-level scoping, like the customer
  filter here, is only as strong as its query building: if users can influence LogQL, escape or use the tenant header.
- **Retention and cost** are per stream: a few large streams compress better and cost less than many small ones, one
  more reason to keep labels few.
