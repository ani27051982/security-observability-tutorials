# Histograms, percentiles and exemplars: why you never average a p99

Author: Animesh Kumar Dubey

> Python 3.13 with prometheus_client 0.27 (classic histogram, exemplars, OpenMetrics) and the OpenTelemetry SDK 1.46
> (exponential histogram over OTLP); Java 21 with Spring Boot 4.2.1 and Micrometer 1.18; **Prometheus v3.17.0** with
> exemplar storage and native histograms. `make test` (integration needs Docker), `make java`.

Builds on [01-red-use-and-golden-signals](../01-red-use-and-golden-signals/) (the latency histogram) and
[02-micrometer-and-otel-metrics](../02-micrometer-and-otel-metrics/) (OTLP into Prometheus). Exemplars link to traces as in
[logging/02](../../logging/02-trace-ids-in-every-line/). Related in engineering-tutorials:
[latency percentiles and capacity planning](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/scalability/latency-percentiles-capacity-planning).

![A fleet of three healthy instances and one degraded one; averaging per-instance p99s hides the degraded instance, merging buckets first gives the fleet p99; exponential histograms remove the choice of buckets and exemplars point at the requests in each bucket](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)). The numbers come from
[tests/regression/golden/fleet_quantiles.json](tests/regression/golden/fleet_quantiles.json).*

```mermaid
flowchart LR
  F[4 instances<br/>3 healthy, 1 degraded] -->|p99 each, then avg| W[0.394 s<br/>-40.1%]
  F -->|sum by le, then histogram_quantile| C[0.681 s<br/>+3.4%]
  F -->|OTLP exponential histogram| N[native histogram<br/>0.662 s, +0.4%]
  C --> X[exemplar: trace_id of a request in the bucket]
```

## The problem

A percentile is not additive. The p99 of a fleet is not the average, the sum or the maximum of the instances' p99s,
and the error is large exactly when it matters: when one instance is bad. The regression test builds a fleet of
three healthy instances (median 40 ms, 3,000 requests each) and one degraded instance (median 300 ms, 1,000 requests)
and computes the fleet's p99 every way people do:

| estimate of the fleet p99 | seconds | error |
|---|---|---|
| exact, from all 10,000 raw samples | 0.6586 | 0 |
| **average of the four instances' p99** | **0.3944** | **-40.1%** |
| maximum of the four instances' p99 | 1.2086 | +83.5% |
| classic histogram, Prometheus default buckets, `sum by (le)` first | 0.6813 | +3.4% |
| classic histogram, SLO buckets | 0.6813 | +3.4% |
| exponential histogram, schema 3 (about 9% per bucket) | 0.6615 | +0.4% |
| exponential histogram, schema 0 (doubling buckets) | 0.7272 | +10.4% |

The averaged p99 says the fleet is fine; the slow requests come from the instance it averaged away. Client-side percentiles (Micrometer's `publishPercentiles`, Prometheus summaries) can only be averaged, so they
have this bug built in. And once you know the p99 is bad, you want an example request: an **exemplar** is a trace id
attached to a bucket, so the slow bucket links to a slow trace.

## When to use it and when not to

**Histograms** for every latency and size you will look at across instances. **Classic buckets** when you know the
SLO thresholds (put bucket bounds on them: "share of requests under 300 ms" is then exact). **Native / exponential
histograms** when you do not want to choose buckets, or the range is wide (microseconds to minutes); they cost a
little more per series and need Prometheus 3 or an OTLP pipeline.

**Client-side percentiles** only for a single process whose number nobody will aggregate (a batch job's own report).
**Averages** never for latency SLOs; the mean is still useful for capacity (`sum / count` is throughput-weighted).

## Requirements

**Functional (unit tests)**

- `classic_quantile` reproduces PromQL's `histogram_quantile`: the rank's bucket, linear interpolation, the highest
  finite bound for ranks in `+Inf`, `NaN` for no data.
- Exponential bucket indexes follow `ceil(log2(v) * 2**schema)`; the estimate's relative error stays under the bucket
  growth factor (9% at schema 3) at p50, p90 and p99.
- On the fleet, the averaged p99 is more than 30% low, the maximum more than 50% high, classic buckets within 10%,
  schema 3 within 2%.
- The app's exemplars appear only when OpenMetrics is negotiated.

**Non-functional (integration, regression and Java tests)**

- Prometheus 3.17 scrapes four real instances; `histogram_quantile(0.99, sum by (le) (...))` equals `classic_quantile`
  on the instances' raw samples to 1e-9, and the averaged form equals the average of per-instance values; the averaged
  form is the further from the exact p99.
- Prometheus stores exemplars whose `trace_id`s are all requests the test made.
- The same 3,000 samples pushed as an OpenTelemetry exponential histogram become a native histogram whose
  `histogram_quantile(0.99, ...)` is within 5% of exact.
- Java: averaging Micrometer's client-side p99s is more than 30% low; merging the SLO buckets is within 15%.

## How it works

**PromQL's arithmetic, in Python** ([quantiles.py](python/metrics_histograms/quantiles.py)):

```python
rank = q * total
i = next(i for i, c in enumerate(cumulative) if c >= rank)
if i == len(bounds):            # the rank is in +Inf: Prometheus returns the highest finite bound
    return bounds[-1]
lower = bounds[i - 1] if i > 0 else 0.0
below = cumulative[i - 1] if i > 0 else 0
return lower + (bounds[i] - lower) * (rank - below) / (cumulative[i] - below)
```

The right query aggregates buckets, then takes the quantile; the wrong one does it the other way round:

```promql
histogram_quantile(0.99, sum by (le) (rate(work_latency_seconds_bucket[5m])))                    # fleet p99
avg(histogram_quantile(0.99, sum by (le, instance) (rate(work_latency_seconds_bucket[5m]))))     # wrong
histogram_quantile(0.99, sum(rate(fleet_latency_seconds[5m])))                                   # native: no le
```

**Exemplars** ([app.py](python/metrics_histograms/app.py)) are attached at observation time and only the OpenMetrics
format carries them, so the app negotiates the format from Prometheus' `Accept` header:

```python
latency.observe(value, exemplar={"trace_id": trace_id})
...
encoder, content_type = choose_encoder(request.headers.get("accept", ""))
```

Prometheus keeps them with `--enable-feature=exemplar-storage` and serves them at `/api/v1/query_exemplars`;
Grafana draws them as dots on the latency panel that open the trace.

**Native histograms through OTLP.** An OpenTelemetry `ExponentialBucketHistogramAggregation` view turns a histogram
into an exponential one; Prometheus 3's OTLP receiver stores it as a native histogram (one series, no `le`).
Inside a native bucket `histogram_quantile` does not draw a straight line: halfway through the bucket from 1 to 2 it
answers 1.414, the bound that double the resolution would have, because the buckets grow by a factor. The integration
test compares `exponential_quantile` with Prometheus at p50 and p99.

**Java** ([PercentileMath](java/src/main/java/dev/animesh/secobs/metrics/histograms/PercentileMath.java),
[WorkController](java/src/main/java/dev/animesh/secobs/metrics/histograms/WorkController.java)) registers the same latency
twice: `serviceLevelObjectives(...)` (buckets, aggregatable) and `publishPercentiles(0.5, 0.99)` (a
`{quantile="0.99"}` gauge per instance, not aggregatable), and the test measures the difference.

## Run it

```bash
PROFILE=degraded make run-python
for i in $(seq 200); do curl -s localhost:8000/work >/dev/null; done
curl -s -H 'Accept: application/openmetrics-text; version=1.0.0' localhost:8000/metrics | grep trace_id | head -3
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_histograms_unit.py](tests/unit/test_histograms_unit.py) | unit | PromQL-identical classic quantile; exponential index and error bound; the fleet's errors; exemplars only in OpenMetrics |
| [test_histograms_regression.py](tests/regression/test_histograms_regression.py) | regression | the p50 and p99 table above for a fixed seed |
| [test_histograms_integration.py](tests/integration/test_histograms_integration.py) | integration | Prometheus 3.17's `histogram_quantile` matches the Python arithmetic on four real instances; exemplars stored; native histogram within 5% |
| [HistogramsTest.java](java/src/test/java/dev/animesh/secobs/metrics/histograms/HistogramsTest.java) | Java | averaging Micrometer's client-side p99s vs merging SLO buckets; both timers in the scrape |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Averaging percentiles | -40.1% on the fleet | `sum by (le)` first, then `histogram_quantile` |
| Client-side percentiles | `{quantile="0.99"}` gauges, only averageable | histograms (`publishPercentileHistogram`, SLO buckets, native) |
| Buckets far from the SLO | schema 0 (doubling) is +10.4% | bounds on the thresholds you report, or exponential schema 3 or higher |
| p99 in `+Inf` | `classic_quantile` returns the highest finite bound | a top bucket above any plausible latency |
| Exemplars missing | the text format drops them | negotiate OpenMetrics; enable exemplar storage |
| Too few requests | `exact()` on 100 samples: the p99 is the second-slowest request | look at p99 over windows with at least a few hundred requests |

## Real-world notes

- **SLOs are ratios, not percentiles.** "99% of requests under 300 ms" is `bucket{le="0.3"} / count`, which aggregates
  perfectly; lesson [05](../05-promql-and-recording-rules/) builds the burn-rate alerts on that ratio.
- **Native histograms are cheaper than they look**: one series per label set instead of one per bucket, which also helps
  with the cardinality budget of lesson [04](../04-cardinality-traps/).
- **Exemplars close the loop** from "p99 is high" to "this trace was slow" in one click; they only work if the trace
  was sampled, so tail sampling that keeps slow traces pairs well with them.
