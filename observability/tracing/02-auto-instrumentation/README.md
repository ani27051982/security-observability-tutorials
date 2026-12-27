# Auto-instrumentation: traces with no tracing code, what the agents capture by default, and what leaks

Author: Animesh Kumar Dubey

> `opentelemetry-instrument` 0.67b2 (FastAPI, ASGI and httpx instrumentations) and the OpenTelemetry Java agent
> 2.34.0 (downloaded by Maven, pinned to the instrumentation BOM), Spring Boot 4.2.1, otel/opentelemetry-collector-contrib
> 0.167.0. `make test` from inside this folder; `make java` runs the Java service under the real agent.

Builds on [01-otel-concepts](../01-otel-concepts/) (the span model). Next: [03-manual-spans-and-attributes](../03-manual-spans-and-attributes/)
for what agents cannot know, [04-context-propagation-http-and-kafka](../04-context-propagation-http-and-kafka/) for what
the agents propagate between services. Pattern background:
[distributed tracing (Java)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/distributedtracing).

![The orders process runs under the agent: GET /orders/{id} SERVER calls GET CLIENT which calls GET /inventory/{sku} SERVER; the agent also captures send/receive spans (4 of 7) and headers and query strings with a bearer token; the Collector's transform processor redacts token= and deletes the authorization header before the file exporter](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  subgraph P[process started by opentelemetry-instrument / -javaagent]
    O["GET /orders/{id} SERVER"] --> C["GET CLIENT"] -->|traceparent| I["GET /inventory/{sku} SERVER"]
  end
  P -->|OTLP/HTTP| T["Collector: transform/redact-query<br/>token=REDACTED, delete authorization"] --> F[(stored spans)]
```

## The problem

`app.py` and `OrdersController.java` import nothing from OpenTelemetry (a unit test checks the
imports). Started under the agent, one request becomes a correct three-span trace across an HTTP
hop. That is the point of agents, and the reason most teams start here. The defaults then surprise them:

* **Noise.** The Python ASGI middleware adds an INTERNAL `http send` span for the response start and
  for each body chunk: **4 of the 7 spans** of this trace (golden `agent_span_trees.json`). Excluding
  them (`OTEL_PYTHON_ASGI_EXCLUDE_SPANS=receive,send`) cuts span volume by 57% for this service.
* **Old attribute names.** Python's HTTP instrumentations still emit `http.method`,
  `http.status_code`, `http.url`, `net.peer.ip` unless `OTEL_SEMCONV_STABILITY_OPT_IN=http` is set.
  The Java agent emits the stable names. A fleet of both shows two schemas.
* **Secrets.** Capturing request headers (`OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_SERVER_REQUEST`,
  `otel.instrumentation.http.server.capture-request-headers`) ships `Authorization: Bearer ...` to the
  tracing backend. Python can sanitize listed fields; the Java agent, with the settings used here, exports
  the captured header as-is (the Java golden records the token). Query strings are worse: Python redacts known
  signature parameters (`sig`, `X-Amz-Signature`), not `token=`, so `?token=...` is stored even with
  every setting tuned.

## When to use it and when not to

**Use it** for every service as the baseline: HTTP servers and clients, gRPC, JDBC, Kafka clients,
Redis and dozens more get correct spans and context propagation in minutes, kept current by the agent's release.

**Be careful when** startup time matters (this small Java service was up 1.3 to 2.5 s after its start without the agent, 4.4 to 6.3 s with it),
when a framework is not supported (spans are silently missing), or when you need business attributes
(add them with manual spans, lesson 03, on top of the agent's).

## Requirements

**Functional**

* Without code changes, `GET /orders/7` is one trace: SERVER -> CLIENT -> SERVER, the inner server's
  parent is the client span (Python in-process and under the real agent; Java under the real agent).
* Default vs tuned agent settings are recorded to golden files: span count (7 vs 3), noise spans (4 vs 0),
  root attribute keys (old vs stable names).
* A captured `Authorization` header is sent in clear by default (Python and Java) and `[REDACTED]` with
  `..._SANITIZE_FIELDS` (Python).
* A `?token=` query parameter leaks even when tuned, and the Collector's `transform` processor removes it.

**Non-functional**

* The agent jar is downloaded by Maven at the pinned version; CI needs no extra step.
* The Python agent test runs `opentelemetry-instrument` as a subprocess against a local OTLP receiver: offline, about 3 seconds.

## How it works

Python: the agent is a launcher. It reads `OTEL_*` variables, installs every instrumentation it finds,
and starts your command.

```python
# python/tracing_autoinst/agent.py (tuned settings)
"OTEL_SEMCONV_STABILITY_OPT_IN": "http",
"OTEL_PYTHON_ASGI_EXCLUDE_SPANS": "receive,send",
"OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_SANITIZE_FIELDS": "authorization,cookie,.*token.*",
```

The unit tests use the same instrumentations in-process (`FastAPIInstrumentor.instrument_app`,
`HTTPXClientInstrumentor.instrument_client`) with an in-memory exporter, so coverage and assertions
do not need a subprocess.

Java: the agent is a `-javaagent` that rewrites Tomcat, Spring MVC and the JDK HTTP client classes at load time.

```xml
<!-- java/pom.xml: the agent, pinned, downloaded before the tests -->
<artifactId>opentelemetry-javaagent</artifactId>
<version>${otel-instrumentation.version}</version>
```

```java
// AgentSpanTreeTest.java: a child JVM under the agent, exporting to an OTLP receiver inside the test
"-javaagent:" + agent, "-Dotel.exporter.otlp.protocol=http/protobuf",
"-Dotel.exporter.otlp.traces.endpoint=http://127.0.0.1:" + receiverPort + "/v1/traces",
"-Dotel.instrumentation.http.server.capture-request-headers=authorization",
```

The receiver decodes `ExportTraceServiceRequest` with `opentelemetry-proto`, renders the tree and
compares it with `src/test/resources/golden/agent-span-tree.txt`.

The Collector cleans up what no agent setting can:

```yaml
# collector.yaml
- replace_pattern(attributes["url.query"], "(?i)(token|api_key|access_token|password)=[^&]*", "$$1=REDACTED")
- delete_key(attributes, "http.request.header.authorization")
```

The file repeats the pattern for `url.full` and for the old names `http.target` and `http.url`. Its first version covered only
the stable names, so it cleaned the tuned agent and stored the token of every service that still ran with the defaults:
exactly the services a second line of defence is for.

## Run it

```bash
make unit regression     # in-process instrumentation, then the real Python agent vs golden files
make integration         # the agent exporting to the redacting Collector
make java                # the Java service under the real agent (child JVM), golden span tree
make collector           # Collector on :4318 writing ./out/traces.jsonl
make run                 # the Python service under opentelemetry-instrument on :8000
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_autoinst_unit.py` | unit | no OpenTelemetry import in the app; one trace across the HTTP hop; old attribute names by default; 4 of 7 spans are send/receive; a 404 is not a server error |
| `tests/regression/test_autoinst_agent_regression.py` | regression | the real `opentelemetry-instrument`: default vs tuned trees, span counts, attribute keys, resource keys; the header leak and its fix; `?token=` still leaking |
| `tests/integration/test_autoinst_integration.py` | integration | through the real Collector nothing with the token is stored; `url.query` becomes `token=REDACTED&page=2`, and so does `http.url` from an agent with default settings |
| `java/.../AgentSpanTreeTest.java` | Java | the Java agent's tree vs golden; the captured Authorization header exported as-is |
| `java/.../OrdersControllerTest.java` | Java | the service's behaviour without the agent |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Agent version drifts (unpinned `latest` jar) | span names and attributes change after a rebuild | pin the jar (here: the BOM version), upgrade on purpose with the golden diff |
| Mixed semconv versions across languages | half the services missing from a dashboard | `OTEL_SEMCONV_STABILITY_OPT_IN=http` (or `http/dup` during migration) |
| Header capture turned on to debug, never off | bearer tokens in the tracing backend for its whole retention | capture only named headers, sanitize, and redact again in the Collector |
| Secrets in query strings | stored even with every SDK setting tuned | never put secrets in URLs; redact in the Collector as a backstop |
| Health checks traced | thousands of useless traces per hour | `OTEL_PYTHON_EXCLUDED_URLS=healthz`, or drop them in the Collector (collector-stack lesson 01) |
| The agent double-instruments a manually instrumented client | duplicate CLIENT spans | disable that instrumentation (`OTEL_PYTHON_DISABLED_INSTRUMENTATIONS`, `otel.instrumentation.<name>.enabled=false`) |

## Real-world notes

* Platform teams ship the agent in the base image and set the `OTEL_*` variables from the deployment
  (or the OpenTelemetry Operator injects them), so application teams get traces without a code change.
* Redaction belongs in two places: as close to the source as possible, and in a Collector tier you
  control, because the second one also catches the services you do not own.
* Golden span trees, as here, are a cheap way to review an agent upgrade: the diff shows renamed spans and new attributes before production does.
