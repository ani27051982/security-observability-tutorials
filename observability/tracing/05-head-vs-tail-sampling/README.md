# Head vs tail sampling: what each keeps of your errors, measured, and how a client can force 100%

Author: Animesh Kumar Dubey

> OpenTelemetry SDK samplers (Python 1.46.2, Java 1.68.0) and the Collector's `tail_sampling` processor
> (otel/opentelemetry-collector-contrib 0.167.0). A seeded 10,000-request workload, so every number below is
> reproducible. `make test`, `make java`.

Builds on [01-otel-concepts](../01-otel-concepts/) (traces and spans) and [04-context-propagation-http-and-kafka](../04-context-propagation-http-and-kafka/)
(the sampled flag travels in `traceparent`). Next: [06-jaeger-and-tempo](../06-jaeger-and-tempo/) stores what you keep.
Pattern background: [distributed tracing (Python)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/python/microservices/distributedtracing).

![The service samples at the root with ParentBased(TraceIdRatio 10%) and keeps 4.1% of errors; the Collector's tail_sampling processor buffers whole traces for decision_wait 2 s, then keeps errors, traces over 500 ms and 5% of the rest: 805 traces with 100% of errors and slow requests](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  R[request starts] --> H{head sampler<br/>trace id < ratio bound?}
  H -- no --> X[not recorded at all]
  H -- yes --> S[spans exported]
  S --> T[Collector tail_sampling<br/>wait 2 s for the whole trace]
  T --> P{error? slower than 500 ms?<br/>else 5%}
  P -- keep --> B[(backend)]
  P -- drop --> Y[dropped]
```

## The problem

Storing every span is expensive (lesson 01: about 140 bytes each, three per request here), so
nearly everyone samples. The question is *when* the decision is made.

**Head sampling** decides when the root span starts, before anyone knows how the request will end.
On the seeded workload (9,702 ok, 98 errors, 200 slow requests):

| policy | traces kept | spans stored | errors kept | slow kept | ok kept |
|---|---:|---:|---:|---:|---:|
| head 1% | 89 | 267 | **0%** | 1.0% | 0.9% |
| head 10% | 1,005 | 3,015 | **4.1%** | 12.5% | 10.1% |
| head 50% | 4,973 | 14,919 | 41.8% | 47.5% | 49.9% |
| tail: errors + > 500 ms + 5% | 805 | 2,415 | **100%** | **100%** | 5.2% |

(`tests/regression/golden/head_vs_tail.json`.) At 10% head sampling you keep 4 of the 98 failed
requests. Tail sampling stores fewer spans than 10% head sampling **and** keeps every failure and
every slow request.

**The price of tail sampling** is memory and topology. The Collector holds every span of every trace
for `decision_wait` before it can decide: 2,000 traces/s x 10 s x 3 spans x 400 bytes = **24 MB** per
replica before overhead. The overhead is not small: 100,000 traces of this lesson's spans (98 bytes each on
the wire) held in Collector 0.167.0 raised its resident memory by 227 MB, about 760 bytes per span, so plan
nearer **46 MB** for that load. And every span of a trace must reach the same Collector replica.

**The edge problem.** `ParentBased` obeys the caller's sampled flag. A client that sends
`traceparent: ...-01` on every request makes you record 100% of its traffic (1,000 of 1,000 in the
tests, against a planned 100). Re-applying the ratio to remote parents brings it back to about 10%
(the Java SDK warns that this configuration is discouraged), **but** `TraceIdRatioBased` decides from
the trace id, which the client also chose: ids with small low-order bits pass every ratio, and 1,000 of
1,000 are kept again. Only a new root with your own id (lesson 04's edge policy) fixes it.

## When to use it and when not to

**Head sampling**: simple, cheap, no extra infrastructure; right for very high volumes of uniform
traffic and for keeping a consistent fraction across services (a 10% service keeps a subset of a
20% one, because the ratio is computed from the shared trace id: tested).

**Tail sampling**: when errors and latency outliers are what you look for, which is most of the
time. Needs a Collector tier with trace-id routing (`loadbalancing` exporter in a first tier) and memory headroom.

**Both**: head-sample very noisy, low-value endpoints in the SDK (or not at all), tail-sample the rest.

## Requirements

**Functional**

* The workload is reproducible: seeded request kinds and durations, seeded trace ids (test-only), explicit span timestamps (no sleeping).
* Head sampling keeps whole traces (3 spans each, never fewer) and a 9 to 11% fraction at ratio 0.10.
* ParentBased: a sampled remote parent is recorded at ratio 0; an unsampled one is dropped at ratio 1.
* The forced-sampling attack: 1,000/1,000 with ParentBased; about 10% with the ratio re-applied and
  random ids; 1,000/1,000 again with chosen ids; about 10% with a new root.
* The Python tail model and the real `tail_sampling` processor keep the same errors and slow traces;
  on a 2,000-request run the processor keeps every error and slow trace and 2.5 to 7.5% of the rest; its own
  metrics count every decision and agree with what reached the exporter.

**Non-functional**

* The unit suite runs in about a second; the integration test sends 6,000 spans to the Collector in about 8 seconds.

## How it works

```python
# python/tracing_sampling/policies.py
def head_sampler(ratio):
    return ParentBased(TraceIdRatioBased(ratio))

def edge_sampler(ratio):   # re-apply the ratio instead of obeying a remote "sampled"
    return ParentBased(TraceIdRatioBased(ratio), remote_parent_sampled=TraceIdRatioBased(ratio))
```
```java
// Sampling.java
Sampler.parentBasedBuilder(Sampler.traceIdRatioBased(ratio))
        .setRemoteParentSampled(Sampler.traceIdRatioBased(ratio)).build();
```

The Collector side, in `collector.yaml`:

```yaml
tail_sampling:
  decision_wait: 2s
  policies:
    - {name: errors, type: status_code, status_code: {status_codes: [ERROR]}}
    - {name: slow, type: latency, latency: {threshold_ms: 500}}
    - {name: baseline, type: probabilistic, probabilistic: {sampling_percentage: 5}}
```

Policies are OR-ed: any match keeps the trace. `tail_decide` / `Sampling.decide` model the same three
policies over in-memory spans; the integration test checks the model against the real processor, and
reads the processor's own counters (`otelcol_processor_tail_sampling_count_traces_sampled{policy=...}`)
from the Collector's metrics endpoint.

One lesson from building the test: the Python `BatchSpanProcessor`'s default queue (2,048 spans)
overflowed at a burst of 6,000 spans and **silently dropped spans**, which turned into partial traces
at the Collector. The test raises `max_queue_size`; in production, watch the SDK's dropped-span log line
and size the queue for your burst.

## Run it

```bash
make unit regression    # samplers and the tail model on 10,000 requests
make integration        # 2,000 traces through the real tail_sampling processor
make java               # the same samplers and model in Java
make table              # the measured table above
make collector          # the tail-sampling Collector on :4318
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_sampling_unit.py` | unit | reproducible workload; head sampling loses most errors; whole traces; consistent ratios across services; ParentBased rules; the forced-sampling attack and which fix works; the tail model keeps all errors and slow traces; buffer arithmetic |
| `tests/regression/test_sampling_regression.py` | regression | the head 1/10/50% vs tail table above |
| `tests/integration/test_sampling_integration.py` | integration | the real processor: complete traces only, every error and slow trace, about 5% of the rest, matching the model and the Collector's own counters |
| `java/.../SamplingTest.java` | Java | the same samplers, attack and tail model |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Tail sampling on several Collector replicas without trace-id routing | partial traces; errors kept without their parent spans | a first tier with the `loadbalancing` exporter keyed by trace id |
| `decision_wait` shorter than the longest trace | late spans follow the decision already made, so an error in one cannot save a dropped trace; once the trace has left memory they are decided again on their own | set it above your p99.9 trace duration; watch the `sampling_late_span_age` histogram |
| `num_traces` too small | traces evicted before the decision | size from traces/s x decision_wait |
| Head sampling plus tail sampling | the tail sampler only sees what the head kept: errors already gone | head-sample only where errors do not matter |
| SDK queue overflow | partial traces, "Queue full, dropping Span" | larger `max_queue_size`, faster export, or less volume |
| Clients setting the sampled flag | your sampling ratio becomes theirs | new root at the edge |

## Real-world notes

* A common production shape: SDKs export 100%, a gateway tier load-balances by trace id, a tail
  tier keeps errors, slow traces and 1 to 10% of the rest, and span-metrics are computed **before**
  sampling so rates and latencies stay exact.
* The SDK's ratio sampler compares the low 64 bits of the trace id with a bound; the `probabilistic` policy here
  compares a salted hash of the whole id. The two decisions are independent, so a 10% head ratio before a
  5% baseline leaves about 0.5% of the normal traces, not 5%.
* The tail sampler's per-policy counters are the first thing to alert on: a sudden drop in
  `policy="errors"` means either fewer errors or a broken instrumentation.
