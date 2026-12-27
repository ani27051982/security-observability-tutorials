# Jaeger and Tempo: one trace in two backends, read back through their APIs, and who else can read it

Author: Animesh Kumar Dubey

> jaegertracing/jaeger:2.23.0, grafana/tempo:3.1.2 (multi-tenant), otel/opentelemetry-collector-contrib 0.167.0 fanning
> out to both; Python (httpx) and Java (java.net.http + Jackson 3) query clients. `make test`, `make java`.

Builds on [01-otel-concepts](../01-otel-concepts/) to [05-head-vs-tail-sampling](../05-head-vs-tail-sampling/): this is
where the kept traces end up. The full Grafana stack around Tempo is
[collector-stack/02-grafana-loki-tempo-prometheus-compose](../../collector-stack/02-grafana-loki-tempo-prometheus-compose/).
Pattern background: [distributed tracing (Java)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/distributedtracing).

![frontend, checkout and payments send one trace with a failed charge over OTLP/HTTP to a Collector, which exports it to Jaeger (GET /api/v3/traces/{id}, no access control) and to Tempo (GET /api/v2/traces/{id}, TraceQL, tenant shop via X-Scope-OrgID)](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  A[frontend / checkout / payments] -->|OTLP/HTTP| C[Collector]
  C -->|otlphttp| J[(Jaeger 2.23.0<br/>/api/v3)]
  C -->|otlphttp + X-Scope-OrgID: shop| T[(Tempo 3.1.2<br/>/api/v2, TraceQL)]
  Q[query client] --> J
  Q --> T
```

## The problem

Choosing a tracing backend is usually done from screenshots. What matters in operation is the read
path: can a script fetch a trace by id, search for failed traces, and do both reliably? And who else can?

Both backends accept OTLP and both answer in OTLP/JSON, but not the same OTLP/JSON:

| | Jaeger 2.23.0 | Tempo 3.1.2 |
|---|---|---|
| by trace id | `GET /api/v3/traces/{id}` -> `{"result": {...}}` | `GET /api/v2/traces/{id}` -> `{"trace": {...}}` |
| ids in the JSON | hex (`83753b51...`) | **base64** (`g3U7UZr2...`) |
| search | service + time range + attribute map (`{"error":"true"}`) | TraceQL: `{ status = error && span.http.response.status_code >= 500 }` |
| unknown id | 404 | **200 with an empty trace**, the same as for another tenant's trace |
| tenancy | none | `X-Scope-OrgID`; 401 without it |
| access control | **none** | **none** (the tenant header is routing, not identity) |

The last row is the security finding, and the integration tests prove it: anyone who reaches Jaeger's
port reads every trace; Tempo refuses a request without a tenant (401) and shows tenant `other` an
empty trace, but **any caller can send `X-Scope-OrgID: shop`** and read the shop's traces. Traces carry
URLs, user ids and, if lesson 03's redaction is missing, worse.

## When to use it and when not to

**Jaeger** when you want a self-contained tracing UI and API (v2 is built on the Collector, so the
same config language), storage in Elasticsearch/OpenSearch/Cassandra/Badger, and search by service and tags.

**Tempo** when traces should be cheap to keep (object storage, no index), you query by trace id from
logs and exemplars (collector-stack lesson 03), and TraceQL covers your searches.

**Neither, exposed**: both need an authenticating proxy (OAuth2 proxy, the Grafana data source
proxy, a gateway with mTLS) and, for Tempo, a proxy that *sets* `X-Scope-OrgID` from the authenticated identity.

## Requirements

**Functional**

* One trace of four spans from three services is exported once and read back from both backends; the
  rendered trees are identical: `frontend GET /cart/checkout -> frontend POST -> checkout POST /checkout (ERROR) -> payments charge (ERROR)`.
* Jaeger lists the three services; searching `payments` with `error=true` finds the trace.
* TraceQL `{ status = error && span.http.response.status_code >= 500 }` and
  `{ resource.service.name = "payments" && name = "charge" }` find it.
* Tempo: no tenant -> 401; tenant `other` -> not found; tenant `shop` -> the trace. Jaeger: 200 with no credentials.
* The parsers accept both envelopes, hex and base64 ids, enum names and numbers, string-encoded integers.

**Non-functional**

* The integration test starts Jaeger, Tempo and a Collector on one Docker network in about 30 seconds,
  and records the raw responses for the unit tests (`RECORD_FIXTURES=1`).

## How it works

```python
# python/tracing_backends/model.py
def hex_id(value, size):
    if len(value) == 2 * size:          # hex, as the OTLP/JSON spec says
        ...
    raw = base64.b64decode(value)       # protobuf's JSON mapping of bytes, as Tempo returns
```

```python
# python/tracing_backends/clients.py
class Tempo:
    def trace(self, trace_id):
        r = self.http.get(f"/api/v2/traces/{trace_id}")
        ...
        if not spans:
            raise NotFound(trace_id)    # an unknown id, or another tenant's trace, is an empty 200
```

```java
// BackendClients.java: the same, with java.net.http and Jackson 3 (tools.jackson)
HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).GET();
if (tenant != null) { b.header("X-Scope-OrgID", tenant); }
```

The Collector fans out with two exporters and sets the tenant on the Tempo one:

```yaml
otlphttp/tempo:
  endpoint: http://tempo:4318
  headers:
    X-Scope-OrgID: shop
```

`tempo.yaml` turns tenancy on with `multitenancy_enabled: true`.

## Run it

```bash
make unit regression     # parsers and clients on the recorded Jaeger and Tempo responses
make integration         # Jaeger + Tempo + Collector; RECORD_FIXTURES=1 refreshes tests/fixtures
make java                # Java clients against a stub server serving the same recordings
make jaeger              # UI on http://127.0.0.1:16686
make tempo               # API on http://127.0.0.1:3200 (send X-Scope-OrgID)
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_backends_unit.py` | unit | both recorded responses parse to the same spans; base64 vs hex ids; enum and integer encodings; Jaeger and Tempo clients (tenant header, empty trace as not found, TraceQL params) on a MockTransport; one trace across three providers |
| `tests/regression/test_backends_regression.py` | regression | the normalised tree and service list from each backend vs golden |
| `tests/integration/test_backends_integration.py` | integration | the real backends return the same tree; tag search and two TraceQL queries find the failed checkout; Tempo 401 / other-tenant empty / any-caller-can-claim-a-tenant; Jaeger readable without credentials |
| `java/.../BackendClientsTest.java` | Java | the same parsing, tenancy and search behaviour in Java |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Query ports reachable from the network | every trace readable without credentials | bind to localhost or a private network; authenticating proxy in front |
| Tenant taken from a client header | tenant isolation that any caller can bypass | the proxy sets `X-Scope-OrgID` from the identity and strips the client's |
| Trace read right after export | 404 from Jaeger or an empty 200 from Tempo for a few seconds (Tempo flushes the live store; search lags more) | retry with backoff, as `until(...)` does; 10 s or more for TraceQL search |
| Comparing ids across backends as strings | "not found" for a trace that exists | normalise to lowercase hex |
| Treating Tempo's empty 200 as success | scripts that report empty traces as found | check for spans, as `Tempo.trace` does |
| Search window too small | traces outside start/end are invisible to search, not to lookup by id | pass explicit `start` and `end` |

## Real-world notes

* Many teams run Tempo behind Grafana only, with no other route to its API, and let Grafana's
  data-source proxy and its users and teams be the access control.
* Jaeger v2 is a Collector distribution: the same receivers, processors and exporters as the
  collector-stack lessons, plus Jaeger's storage and query extensions.
* Retention is a security setting: traces are as sensitive as logs; keep them for days, not months, unless a regulation says otherwise.
