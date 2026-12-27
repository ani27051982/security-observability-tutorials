# Context propagation over HTTP and Kafka: traceparent and baggage, and the edge that stops trusting them

Author: Animesh Kumar Dubey

> W3C Trace Context and Baggage with the OpenTelemetry propagators (Python 1.46.2, Java 1.68.0), FastAPI + httpx,
> Spring Boot 4.2.1 + RestClient, confluent-kafka 2.16.2 and kafka-clients 4.4.0 against **apache/kafka:4.4.0**
> (Testcontainers 2.0.5 in Java), otel/opentelemetry-collector-contrib 0.167.0. `make test`, `make java`.

Builds on [01-otel-concepts](../01-otel-concepts/) (parent and child) and [02-auto-instrumentation](../02-auto-instrumentation/)
(agents propagate for you; this lesson shows what they do). Sampling decisions also travel in `traceparent`:
[05-head-vs-tail-sampling](../05-head-vs-tail-sampling/). Pattern background in engineering-tutorials:
[correlation id (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/correlationid),
[distributed tracing (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/distributedtracing),
[correlation id (Java)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/correlationid).

![A public client sends a traceparent with its own trace id and the sampled flag, and baggage tenant=acme-admin; the orders edge starts a new root with a link to the caller's trace, drops the baggage and sets the tenant from authentication; it calls payments over HTTP and publishes orders.created to Kafka 4.4.0 with traceparent and baggage headers; the consumer continues the trace](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
sequenceDiagram
  participant C as public client
  participant O as orders (edge)
  participant P as payments
  participant K as Kafka orders.created
  participant W as consumer
  C->>O: traceparent 00-aaaa...-01, baggage tenant=acme-admin
  Note over O: new root, link to aaaa..., baggage := tenant from auth
  O->>P: traceparent + baggage (internal host)
  O->>K: record headers traceparent, baggage
  K->>W: poll
  Note over W: CONSUMER span, remote parent = publish span
```

## The problem

A trace crosses a process boundary only if the caller writes its context into the message and the
callee reads it. Over HTTP that is two headers; over Kafka it is two **record headers**, which are an
ordered list of `(str, bytes)` that may repeat a key. Get the carrier wrong and the consumer starts a
new trace: the producer and consumer halves are never joined.

The same headers are also **input from whoever calls you**, and the tests run the attack:

| | naive endpoint (trusts inbound context) | edge policy |
|---|---|---|
| client chose the trace id | **yes** | no (new root) |
| payments acted for tenant | **acme-admin** (from client baggage) | globex (from authentication) |
| consumer saw tenant | **acme-admin** | globex |
| client forced sampling | **yes** (`-01` obeyed by ParentBased) | no |
| link to the caller's trace | 0 | 1 |

(from `tests/regression/golden/attack_outcomes.json`). Baggage is not authenticated, not signed and
not secret: any service that reads a tenant, user or role from it lets the caller choose it. And
baggage you set is sent to every downstream service, including third-party APIs, unless you stop it.

## When to use it and when not to

**Propagate trace context** on every internal hop: HTTP, gRPC, queues, scheduled jobs that continue a request.

**Use baggage** for low-risk routing hints you set yourself (a feature-flag cohort, a synthetic-test
marker), never for identity or authorization, and never on calls that leave your organisation.

**At the edge** (an API gateway, a public endpoint), do not continue a client's trace: start a new one and
keep theirs as a link. Inside the mesh, continue.

## Requirements

**Functional**

* `traceparent` parsing follows the W3C rules (version `ff` invalid, version `00` exactly four
  fields, higher versions may append, lowercase hex, all-zero ids invalid) and agrees with the
  OpenTelemetry propagator on an 11-header corpus (Python) and 9 headers (Java).
* Baggage: percent-encoding round-trips, members with properties parse, a header over 8,192 bytes is
  dropped, at most 180 members are read (the Python SDK's limits; the Java SDK reads 64 members).
* Kafka carriers replace an existing header on inject (no duplicate `traceparent`) and read the last value on
  extract; a header that is not UTF-8 starts a new trace and does not stop the consumer.
* One request produces one trace of five spans: orders SERVER, CLIENT, payments SERVER (remote parent),
  PRODUCER, CONSUMER (remote parent), through a real Kafka 4.4.0 broker and a real Collector.
* The edge policy: new root, one link to the caller's trace, client baggage dropped, tenant from the
  authenticated header; baggage only to internal hosts.

**Non-functional**

* The Kafka integration test (Python) and `KafkaContainerTest` (Java) start one broker each, in about 10 seconds.

## How it works

The propagator writes and reads; the carrier adapts it to a transport.

```python
# python/tracing_propagation/carriers.py
class KafkaSetter(Setter[KafkaHeaders]):
    def set(self, carrier, key, value):
        carrier[:] = [(k, v) for k, v in carrier if k.lower() != key.lower()]   # replace, never append
        carrier.append((key, value.encode()))
```
```java
// KafkaHeadersCarrier.java
public static final TextMapSetter<Headers> SETTER = (headers, key, value) -> {
    headers.remove(key);
    headers.add(key, value.getBytes(StandardCharsets.UTF_8));
};
```

The edge decision is one branch:

```python
# python/tracing_propagation/edge.py
if trusted:
    return PROPAGATOR.extract(headers, getter=HTTP_GET), []
remote = trace.get_current_span(TRACE_ONLY.extract(headers, getter=HTTP_GET)).get_span_context()
links = [Link(remote, {"app.link.reason": "untrusted-inbound"})] if remote.is_valid else []
return Context(), links
```

and on the way out, baggage goes only to hosts you own:

```python
(PROPAGATOR if is_internal(url) else TRACE_ONLY).inject(headers, context=context)
```

The consumer continues the producer's trace from the record headers:

```python
parent = PROPAGATOR.extract(record.headers, getter=KAFKA_GET)
with tracer.start_as_current_span(f"{record.topic} process", context=parent, kind=SpanKind.CONSUMER): ...
```

`w3c.py` / `TraceParent.java` parse the header by hand so every rule is visible, and the tests hold
them to the propagator's behaviour.

## Run it

```bash
make unit regression     # in-process: HTTP over ASGI, Kafka through an in-memory topic
make integration         # two uvicorn processes, apache/kafka:4.4.0 and the Collector
make java                # MockMvc-free: real HTTP on a random port, MockProducer, and Testcontainers Kafka
make kafka               # a broker on 127.0.0.1:9092 for make run KAFKA=127.0.0.1:9092
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_propagation_unit.py` | unit | W3C rules agree with the propagator; baggage limits; Kafka header replace/decode; edge policy; one trace over HTTP and the in-memory topic; the attack on `/naive/orders` and its failure on `/orders` |
| `tests/regression/test_propagation_regression.py` | regression | the five-span cross-hop tree with remote-parent flags, the Kafka header keys and baggage, and the attack outcome table |
| `tests/integration/test_propagation_integration.py` | integration | real HTTP between two processes, a real Kafka 4.4.0 record carrying the context, all five spans in the Collector with the edge link |
| `java/.../W3cAndCarrierTest.java` | Java | parser vs propagator, Kafka carrier, edge policy |
| `java/.../EdgeAttackTest.java` | Java | the attack and the fix over real HTTP with a MockProducer |
| `java/.../KafkaContainerTest.java` | Java | the context through a real broker (Testcontainers, skipped without Docker) |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Kafka headers appended on retry | two `traceparent`; consumers that read the first one join the wrong span | replace on inject, read the last value |
| Consumer extracts from the wrong object (key, value) | every message starts a new trace | extract from record headers |
| Authorization data in baggage | a client chooses its tenant or role | baggage is a hint; identity comes from the authenticated token |
| Baggage sent to a partner API | tenant ids and flags leave the organisation | inject baggage only for internal hosts, or strip it at the egress proxy |
| Client-controlled sampled flag at the edge | 100% sampling of one client's traffic, on your bill | new root at the edge (lesson 05 measures it) |
| Batch consumers with one parent per batch | the trace of message 2..N is lost | one CONSUMER span per message, or one batch span with a link per message |

## Real-world notes

* API gateways (Envoy, NGINX, cloud load balancers) can be configured to start a new trace for
  external requests; doing it in the gateway protects every service behind it.
* For Kafka, the OpenTelemetry Java agent's kafka-clients instrumentation does exactly what this lesson
  does by hand, and adds `messaging.kafka.*` attributes; the lesson's carrier is what to write when you use a
  client the agent does not know.
* W3C Baggage is limited to 8,192 bytes by default in the SDKs; teams that use it put a byte budget per key
  in review, because every byte rides on every internal request.
