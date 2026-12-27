# Collector pipelines: receivers, processors and exporters, what `validate` proves, and what it cannot

Author: Animesh Kumar Dubey

> otel/opentelemetry-collector-contrib 0.167.0 (`otelcol-contrib validate` from the pinned image in the unit tests),
> a Python and a Java lint over the same configs. `make test`, `make java`, `make validate`, `make lint`.

First lesson of [collector-stack](../). Next: [02-grafana-loki-tempo-prometheus-compose](../02-grafana-loki-tempo-prometheus-compose/)
runs a Collector in front of three stores. Collectors carry most of the [tracing](../../tracing/) lessons too:
redaction in [tracing/03](../../tracing/03-manual-spans-and-attributes/), tail sampling in
[tracing/05](../../tracing/05-head-vs-tail-sampling/). Pattern background in engineering-tutorials:
[log aggregation (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/logaggregation),
[sidecar (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/sidecar).

![The gateway Collector: an otlp receiver on 0.0.0.0:4318, processors in order (memory_limiter first, filter/drop-health, attributes/strip-secrets, batch last), exporters otlphttp/vendor with the token from an environment variable and file/archive for a local copy](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  R[otlp receiver] --> M[memory_limiter] --> F[filter/drop-health] --> A[attributes/strip-secrets] --> O[resource/org] --> B[batch]
  B --> V[otlphttp/vendor<br/>token from env]
  B --> L[file/archive]
```

## The problem

A Collector config is a small program: **receivers** take data in, **processors** run in the listed
order, **exporters** send it out, and a **pipeline** (per signal) wires them. `otelcol-contrib validate`
loads it the way the binary would and fails on what cannot run:

```
'processors' unknown type: "batchh" for id: "batchh"
service::pipelines::traces: references exporter "otlphttp/vendor" which is not configured
```

It cannot know intent. `configs/broken/valid-but-unsafe.yaml` passes `validate` (exit 0) and has six
problems, each of which has caused an incident somewhere:

1. `memory_limiter` **after** `batch`: under a spike the batch buffers fill before the limiter can refuse data; the Collector is OOM-killed and drops everything in memory.
2. Data leaves for a vendor with **no processor that removes anything**: every header and attribute the SDKs captured goes out.
3. A **literal bearer token** in the file, which ends up in Git, in ConfigMaps and in every support bundle.
4. **TLS verification off** to a public endpoint.
5. **pprof on 0.0.0.0**: heap dumps of a process that holds your telemetry, to anyone on the network.
6. An **unused processor** that someone believes is redacting e-mails.

`lint.py` / `PipelineLint.java` find all six, and nothing in the gateway config.

## When to use it and when not to

**Use a gateway Collector** wherever telemetry leaves a trust boundary (to a vendor, another team, another
region): one place to drop, redact, enrich and rate-limit. Validate and lint every change in CI.

**Do not** put business logic in it (routing per customer, transformations nobody can test); keep it to
policy that applies to all data, and test that policy as the integration test here does.

## Requirements

**Functional**

* `validate` from the pinned image accepts `gateway.yaml`, `vendor-sink.yaml` and `valid-but-unsafe.yaml`,
  and rejects `unknown-type.yaml` and `undefined-reference.yaml` with the messages above.
* The lint reports nothing for the gateway and the sink, exactly six findings for `valid-but-unsafe.yaml`,
  and the batch-before-filter rule on a constructed config.
* "Leaves the cluster" means: a dotted host that is not localhost, not `*.svc`, `*.svc.cluster.local` or `*.internal`,
  or a host from `${env:...}` (assume the worst).
* Through the real gateway: `/healthz` and `/readyz` spans never reach the vendor; the `authorization`
  header attribute is deleted; `user.email` arrives as its SHA-256; the resource carries `org.collector.tier=gateway`;
  the local archive holds the same single span.

**Non-functional**

* Each `validate` run takes about a second (a local image, no network); the unit suite about 8 seconds.

## How it works

The order is the policy:

```yaml
# configs/gateway.yaml
processors: [memory_limiter, filter/drop-health, attributes/strip-secrets, resource/org, batch]
```

```yaml
attributes/strip-secrets:
  actions:
    - {key: http.request.header.authorization, action: delete}
    - {key: user.email, action: hash}        # still groupable, no longer readable
otlphttp/vendor:
  endpoint: ${env:VENDOR_ENDPOINT}
  headers:
    authorization: ${env:VENDOR_TOKEN}       # never a literal
```

The lint reads the YAML as a graph:

```python
# python/collector_pipelines/lint.py
if "memory_limiter" in map(ctype, procs) and ctype(procs[0]) != "memory_limiter":
    findings.append(f"{name}: memory_limiter must be the first processor, not {procs[0]}")
external = [e for e in p.get("exporters", []) if is_external(exporters.get(e, {}).get("endpoint"))]
if external and not any(ctype(x) in SCRUBBERS for x in procs):
    findings.append(f"{name}: exports outside ({', '.join(external)}) with no processor that removes data")
```

```java
// PipelineLint.java: the same rules, SnakeYAML
if (types.contains("memory_limiter") && !types.get(0).equals("memory_limiter")) { ... }
```

The integration test runs two Collectors on one Docker network: the gateway, and a second Collector
(`vendor-sink.yaml`) standing in for the vendor, so the test reads exactly what left.

## Run it

```bash
make validate     # otelcol-contrib validate on every config; two fail on purpose
make lint         # the checks validate does not make
make unit regression integration
make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_pipelines_unit.py` | unit | `validate` (pinned image) accepts three configs and rejects two with the expected errors; the lint is clean on the gateway and finds the six problems `validate` accepts; what counts as leaving the cluster |
| `tests/regression/test_pipelines_regression.py` | regression | every config's pipeline graph and findings vs golden |
| `tests/integration/test_pipelines_integration.py` | integration | through the real gateway to a stand-in vendor: health checks dropped, authorization deleted, e-mail hashed, resource enriched, archive written |
| `java/.../PipelineLintTest.java` | Java | the Java lint gives the same findings on the same files |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| `memory_limiter` missing or not first | OOM kills under spikes, all buffered data lost | first processor, limits below the container limit |
| A typo in a processor id that is still defined | the pipeline runs without it; "unused component" | lint for unused components |
| Secrets in the config | tokens in Git history and ConfigMaps | `${env:...}` from a secret store |
| `filter` with `error_mode: propagate` and a bad expression | the whole batch rejected | `error_mode: ignore` plus a test that the filter drops what it should |
| `insecure_skip_verify` left from debugging | MITM-able export of all telemetry | lint; pin CA bundles instead |
| debug extensions (pprof, zpages) on 0.0.0.0 | heap and live data exposed | bind to 127.0.0.1, port-forward when needed |

## Real-world notes

* Teams run two tiers: an agent per node (cheap, close to the source) and a gateway (policy, egress,
  tail sampling). Both configs go through `validate` and a policy lint in CI.
* Hashing (`action: hash`) keeps a field usable for counting and grouping without exposing it; it is
  not anonymisation (e-mail addresses are guessable), so it complements deletion, it does not replace it.
* The Collector's own telemetry (`service.telemetry`) is where refused, dropped and failed-export counts show up; alert on them.
