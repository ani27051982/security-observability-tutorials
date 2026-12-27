# OpenTelemetry concepts: one checkout as one trace, with a resource, span kinds and semantic conventions

Author: Animesh Kumar Dubey

> OpenTelemetry SDK 1.46.2 (Python) and 1.68.0 (Java, via the instrumentation BOM 2.34.0), FastAPI and Spring Boot 4.2.1,
> otel/opentelemetry-collector-contrib 0.167.0. `make test` from inside this folder; `make java` for the Java version.

First lesson of [tracing](../). The next ones build on it: [02-auto-instrumentation](../02-auto-instrumentation/)
(the same spans without writing them), [03-manual-spans-and-attributes](../03-manual-spans-and-attributes/)
(events, exceptions, links, redaction), [04-context-propagation-http-and-kafka](../04-context-propagation-http-and-kafka/)
(one trace across processes). The pattern itself, without OpenTelemetry, is in engineering-tutorials:
[distributed tracing (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/distributedtracing),
[(Java)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/distributedtracing),
[(Go)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/go/microservices/distributedtracing).

![A client calls POST /checkout on the shop; the SERVER span has three children (inventory.reserve INTERNAL, SELECT orders CLIENT, POST payments CLIENT); ended spans go through the SDK span processor to a Collector over OTLP/HTTP](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py` ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  C[client] -->|POST /checkout| S["POST /checkout<br/>SERVER"]
  S --> R["inventory.reserve<br/>INTERNAL"]
  S --> D["SELECT orders<br/>CLIENT db.system.name=postgresql"]
  S --> P["POST<br/>CLIENT payments.internal:8443"]
  S -. ended spans .-> SDK[TracerProvider<br/>Resource: service.name=shop]
  SDK -->|OTLP/HTTP| COL[Collector] --> F[(traces.jsonl)]
```

## The problem

A request that is slow or fails crosses four things: your handler, an internal step, a database and a
payment API. Logs tell you each piece happened; they do not tell you which piece made *this* request
take 2 seconds. A **trace** is the tree of timed operations (**spans**) of one request, all sharing a
trace id, each pointing at its parent. Most of what goes wrong with tracing goes wrong in the data
model, before any backend is involved:

* The service name is put on every span as an attribute instead of on the **Resource**, so it is
  sent and stored again for every span. In OTLP the resource and the instrumentation scope cost
  **298 bytes once per batch**; a span costs **141 bytes** (`tests/regression/golden/otlp_sizes.json`).
* Old attribute names. The HTTP semantic conventions went stable with `http.request.method`,
  `http.response.status_code` and `url.full`; an SDK upgrade that switches names empties every
  dashboard built on `http.method`. Lesson 02 shows the Python auto-instrumentation still emits the
  old names by default.
* Status. A 404 returned by your server is not a server error, but a 404 your client received is a
  failed call. Get this backwards and the error-rate panel is either always red or never red.
* Two roots where there should be one: a child created outside its parent's context becomes an
  orphan, and the trace splits.

## When to use it and when not to

**Use the manual SDK, as here, when** you want to learn the model, instrument a library or a code
path no auto-instrumentation knows (an internal step, a business operation), or run in a
process where agents are not allowed.

**Do not** hand-write spans that auto-instrumentation already produces (HTTP server and client,
database drivers): you get duplicates and drift from the conventions. Use lesson 02 for those and
add manual spans only for what is yours.

## Requirements

**Functional (checked by the tests)**

* `POST /checkout` produces exactly one trace with one SERVER root and three children, in order:
  `inventory.reserve` (INTERNAL), `SELECT orders` (CLIENT), `POST` (CLIENT).
* The Resource carries `service.name=shop`, `service.version=1.4.0`, `deployment.environment.name`;
  no span repeats them as attributes.
* Every attribute name is a stable semantic-convention name (`lint_attributes` finds nothing);
  `db.query.text` holds a parameterised query (`$1`), never values.
* Span status follows the HTTP rule: client spans are ERROR on >= 400, server spans only on >= 500.
  A declined card (402) is ERROR on the client span only; a payments outage (503 -> 502) is ERROR on both.
* An empty order is a single SERVER span with status UNSET and `http.response.status_code=400`.

**Non-functional**

* Unit tests run offline in under a second (in-memory exporter, `SimpleSpanProcessor`).
* The integration test sends spans over OTLP/HTTP to the pinned Collector and reads them back from its file exporter.

## How it works

The provider owns the Resource; spans only carry what describes the operation.

```python
# python/tracing_concepts/telemetry.py
resource = Resource.create({"service.name": service, "service.version": version,
                            "deployment.environment.name": environment})
provider = TracerProvider(resource=resource)
provider.add_span_processor(BatchSpanProcessor(exporter, schedule_delay_millis=200) if batch else SimpleSpanProcessor(exporter))
```

```java
// java/.../TelemetryConfig.java
Resource resource = Resource.getDefault().merge(Resource.create(Attributes.builder()
        .put("service.name", SERVICE).put("service.version", VERSION)
        .put("deployment.environment.name", env).build()));
```

`SimpleSpanProcessor` exports each span as it ends (tests); `BatchSpanProcessor` queues and sends in
batches (servers). The span kind tells a backend how to draw the edge: SERVER and CLIENT pairs become
service-graph edges, INTERNAL stays inside the service.

The status rule is one line in both languages, and it is the line most hand-written instrumentation gets wrong:

```python
def http_span_status(kind, status_code):
    if status_code >= 500 or (kind == SpanKind.CLIENT and status_code >= 400):
        return StatusCode.ERROR
    return StatusCode.UNSET
```

`render` (Python) and `SpanTree.render` (Java) print a trace as a tree, ordered by start time;
`check_tree` / `SpanTree.problems` report more than one trace id, more than one root, or a child that
ends after its parent. `lint_attributes` / `SemconvLint.lint` map 14 renamed attributes to their stable
names and flag process attributes (`service.name`, `host.name`) put on spans.

`otlp_size` encodes spans exactly as the OTLP exporter would and measures the request: 1 span 436
bytes, 10 spans 1,678, 100 spans 14,098.

## Run it

```bash
make unit            # offline, in-memory
make regression      # span trees and OTLP sizes vs golden files
make integration     # the pinned Collector in Docker
make java            # Spring Boot version, mvn verify with the 90% coverage gate
make collector       # a Collector on 127.0.0.1:4318 writing ./out/traces.jsonl
make run             # the shop on :8000, exporting to $(OTLP)
curl -s -XPOST localhost:8000/checkout -H 'content-type: application/json' \
  -d '{"items":[{"sku":"A1","cents":900}],"card":"4242"}'
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_otel_concepts_unit.py` | unit | one root and three children; resource on the provider, not on spans; stable attribute names; the HTTP status rule for six codes; 402 vs 502 status asymmetry; orphan and two-trace detection; resource cost amortised over a batch |
| `tests/regression/test_otel_concepts_regression.py` | regression | the span tree of paid, declined and outage checkouts, and OTLP bytes for 1/10/100 spans, against `golden/` |
| `tests/integration/test_otel_concepts_integration.py` | integration | two requests over OTLP/HTTP to the real Collector arrive as two complete traces with `deployment.environment.name=integration` |
| `java/.../CheckoutControllerTest.java` | Java | the same tree, resource and statuses through MockMvc |
| `java/.../RulesTest.java` | Java | status rule, lint, broken-tree detection, exporter wiring |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| A child span started without the parent context (a thread pool, a callback) | `check_tree` reports two roots; the backend shows two traces | pass the context explicitly or wrap the executor (`Context.taskWrapping` in Java, `contextvars.copy_context` in Python) |
| Service name as a span attribute | larger exports; `lint_attributes` flags it | set it on the Resource (or `OTEL_SERVICE_NAME`) |
| Old and new semconv names mixed across services | dashboards that show half the fleet | lint in CI; opt in to stable names everywhere |
| 4xx on a server span marked ERROR | error-rate alerts fire on every bad request a client sends | `http_span_status` |
| `BatchSpanProcessor` not flushed on shutdown | the last spans of a process never arrive | call `provider.shutdown()` (Spring: `destroyMethod = "close"`) |
| Raw SQL with values in `db.query.text` | personal data in the tracing backend | parameterised queries only; lesson 03 adds redaction |

## Real-world notes

* Teams standardise the Resource in one place (a platform library or the Collector's
  `resourcedetection`/`k8sattributes` processors) so every service reports the same keys:
  `service.name`, `service.namespace`, `service.version`, `deployment.environment.name`, `k8s.*`.
* The OTLP cost per span here (about 140 bytes before compression) is why span count, not request count, drives the tracing bill.
  Gzip makes a batch of 100 of the checkout's spans six times smaller (22.3 KB to 3.7 KB), but a backend bills the
  uncompressed bytes or the spans; sampling (lesson 05) is what really changes it.
* The stable HTTP conventions are the contract between your services and your dashboards; lint them
  in CI like an API schema.
