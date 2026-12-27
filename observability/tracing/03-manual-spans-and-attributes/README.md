# Manual spans and attributes: events, exceptions, links, limits, and keeping card numbers out of your traces

Author: Animesh Kumar Dubey

> OpenTelemetry SDK 1.46.2 (Python), 1.68.0 (Java), **Go 1.27 with go.opentelemetry.io/otel 1.48.0**, FastAPI, Spring Boot
> 4.2.1, otel/opentelemetry-collector-contrib 0.167.0 (redaction processor). `make test`, `make java`, `make go`.

Builds on [01-otel-concepts](../01-otel-concepts/) and [02-auto-instrumentation](../02-auto-instrumentation/) (agents
give you HTTP spans; this lesson adds what only your code knows). Links between traces come back in
[04-context-propagation-http-and-kafka](../04-context-propagation-http-and-kafka/). Pattern background:
[distributed tracing (Go)](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/go/microservices/distributedtracing).

![POST /pay is one trace (POST /pay SERVER, payment.authorize with a fraud.checked event, POST acquirer CLIENT with one exception event and ERROR on timeout); POST /settle starts a new trace whose settlement.batch span links to each payment; before storage spans pass span limits, the RedactingExporter and the Collector's redaction processor](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  subgraph T1[trace of one payment]
    S["POST /pay SERVER"] --> A["payment.authorize<br/>event fraud.checked"] --> G["POST acquirer CLIENT<br/>exception event, ERROR"]
  end
  B["settlement.batch CONSUMER<br/>new trace"] -. link .-> A
  A --> L[span limits: 32 attributes] --> R[RedactingExporter<br/>then cut at 256 chars] -->|OTLP| C[Collector redaction] --> DB[(backend)]
```

## The problem

Business context lives in manual spans: amounts, card brand, fraud score, outcome. So do the leaks.
A developer adds `span.set_attribute("app.request.body", json.dumps(body))` to debug a payment, and
every card number and e-mail address for the next 30 days of retention sits in a tracing backend that
the whole engineering org can search. One such attribute puts that backend in PCI DSS scope.

The tests reproduce it: with `PAYMENTS_DEBUG_BODY=1` and no redaction, the card number and the e-mail
are in the exported spans. With the redacting exporter they are replaced and counted
(`card_number: 1, email: 2`). With the SDK redaction switched off, the Collector's `redaction`
processor still masks them (`****`, `redaction.masked.count`).

The other three things manual instrumentation gets wrong:

* **Exceptions recorded twice.** Python's `start_as_current_span` records an escaping exception by
  default; if you also call `record_exception`, the span carries two `exception` events. The tests
  assert exactly one, with `exception.type`, `exception.message` and a stack trace.
* **Status for business outcomes.** A payment blocked by the fraud check is a correct answer, not an
  error: `app.payment.outcome=blocked`, status UNSET. Marking it ERROR makes the error rate a fraud rate.
* **Unbounded attributes.** A 10,000-character body costs 10 KB per span in every backend. With values cut at
  256 characters and 32 attributes per span, the tests measure: the value has 256 characters, 41 attributes
  become 32 and 9 are counted as dropped.

**Links** answer the batch question: a settlement run settles 3 payments from 3 different traces. It
cannot have three parents, so it starts a new trace and links to each payment span.

## When to use it and when not to

**Use manual spans** for operations that mean something to the business or that no library sees
(authorization decisions, batch jobs, retries inside one call), and for attributes you will query by.

**Do not** wrap every function: a span costs about 140 bytes on the wire and some CPU for its ids and timestamps; the trace becomes
unreadable long before it becomes expensive. Do not put identifiers of people in attributes unless
you need to search by them and your backend's access and retention allow it.

## Requirements

**Functional**

* `POST /pay` -> one trace: `POST /pay` SERVER -> `payment.authorize` -> `POST` CLIENT (acquirer).
* `payment.authorize` has exactly these attributes: amount, currency, brand, last 4 digits, outcome; one `fraud.checked` event.
* A gateway timeout (card ending 0005): one `exception` event, status ERROR "gateway timeout" on the
  client span, "authorization failed" on its parent, ERROR on the server span (504).
* A blocked payment (score >= 0.8): HTTP 402, status UNSET, `app.payment.outcome=blocked`.
* `POST /settle` -> a new root `settlement.batch` (CONSUMER) with one link per authorized payment, up to the limit of
  64 links per span (more are counted as dropped, so a bigger batch needs several spans). A payment authorized while a
  settlement runs belongs to the next one.
* Redaction by key (`authorization`, `cookie`, `password`, `cvv`, ...) and by value: Luhn-valid card
  numbers (a 16-digit order id that fails Luhn is kept), JWTs, AWS access key ids, e-mail addresses. It covers
  attributes, lists of strings, event attributes and the text of an error status.
* A value is cut at 256 characters after redaction, never before.
* Python, Java and Go implement the same rules and pass the same cases.

**Non-functional**

* Go: `go test -coverprofile` at **100%** of statements, included in the section badge.
* The Collector config is the second line of defence and is exercised in the integration test.

## How it works

Python records the exception itself, once, and tells the context manager not to:

```python
with tracer.start_as_current_span("POST", kind=SpanKind.CLIENT, record_exception=False, ...) as client:
    try:
        auth = gateway(card)
    except GatewayTimeout as exc:
        client.record_exception(exc)
        client.set_status(Status(StatusCode.ERROR, "gateway timeout"))
        client.set_attribute("error.type", "GatewayTimeout")
        raise
```

Go has no context manager, so the same rule is explicit: `client.RecordError(err)`, then
`client.SetStatus(codes.Error, "gateway timeout")`. Java: `client.recordException(e)` in the `catch`.

The redactor is an exporter wrapper, because a finished span is read-only in all three SDKs:

```python
# python/tracing_manual/redact.py
return ReadableSpan(name=span.name, context=span.context, parent=span.parent, attributes=attributes, status=status, ...)
```
```go
// go/redact.go
stub := tracetest.SpanStubFromReadOnlySpan(s)
stub.Attributes = redactAttrs(stub.Attributes, r.Hits)
cut(stub.Attributes)
out[i] = stub.Snapshot()
```
```java
// RedactingSpanExporter.java
return new DelegatingSpanData(span) { public Attributes getAttributes() { return attributes; } ... };
```

**Cut after redacting, not before.** The first version set the SDK's own length limit
(`max_span_attribute_length=256`). The SDK cuts when the attribute is set, long before any exporter runs, so a card number
that started at character 243 reached the redactor as 12 digits, an address as `ana.maria@shop` and a JWT without its
last part. No rule knows half a secret, and all three were exported. Now the SDK limits only counts, and the exporter cuts
once the whole value has been through the rules. A Collector that redacts needs whole values for the same reason, so
with `PAYMENTS_REDACT=0` nothing is cut in the process.

**The status text is an attribute in disguise.** `start_as_current_span` copies the message of an escaping exception into
the span's status. The exception event was redacted; `ValueError: card 4111 ... declined` in the status was not. Now
it is. The Collector's `redaction` processor does not read the status text, so this one has to be right in the SDK.

Card numbers are matched as 13 to 19 digits (with spaces or dashes) **and** a passing Luhn check,
which is what keeps order ids and timestamps out of the false positives. Each group of digits is checked with its
neighbours: `4111 1111 1111 1111 12/27` as one number is 18 digits and fails the check.

The value rules read a text once. An exception message can carry text the caller chose, and the first version of the
e-mail rule started again at every character of it: 32,000 characters of `a.a.a.` took 0.8 s in Python. The rules now
take a whole run of characters at a time (possessive `++`, an atomic group) and find exactly what the slow ones
found. Go keeps the plain patterns, because its `regexp` package matches in linear time by design. Lesson
[04-pii-redaction](../../logging/04-pii-redaction/) explains the technique.

```python
"email": re.compile(f"(?P<secret>{_LOCAL}++@{_DOMAIN}|{_LOCAL}*?%40{_DOMAIN})|{_LOCAL}++"),   # %40: an @ in a query string
```

Links and limits:

```python
links = [Link(ctx, {"app.link.reason": "settles"}) for ctx in pending]
with tracer.start_as_current_span("settlement.batch", kind=SpanKind.CONSUMER, links=links): ...
LIMITS = SpanLimits(max_span_attributes=32, max_events=16, max_links=64)   # the length: RedactingExporter, see above
```

## Run it

```bash
make unit regression integration    # Python; integration runs the redacting Collector
make java                           # Spring Boot version, 90% gate
make go                             # Go version with coverage
make run                            # payments on :8000; PAYMENTS_DEBUG_BODY=1 to see the leak
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_manual_spans_unit.py` | unit | attributes, event, one exception event, statuses, links across traces, a payment that arrives during a settlement, the leak without redaction and its removal with it, fifteen redaction cases, a secret at the 256-character edge, the text of an error status, crafted text costs less than 15 times ordinary text (and 32 times the digits about 32 times the time), the rules find what slow reference patterns find on 20,000 generated strings, limits (256 chars, 32 kept, 9 dropped, the counts still in the redacted copy) |
| `tests/regression/test_manual_spans_regression.py` | regression | every exported span (attributes, events, statuses) for authorized, timeout and blocked payments, with the debug body redacted |
| `tests/integration/test_manual_spans_integration.py` | integration | with SDK redaction off, the Collector's redaction processor masks the cards (with and without separators) and the e-mail (also with `%40`) in span and event attributes |
| `go/payments_test.go` | Go | the same tree, statuses, links, limits and redaction rules in Go (100% coverage) |
| `java/.../PaymentsControllerTest.java`, `RedactionTest.java` | Java | the same in Java |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Debug attributes with request bodies | card numbers, e-mails, tokens searchable in the tracing UI | redact in the SDK and in the Collector; block `*.body` attributes in review |
| `record_exception` plus the default handler | two exception events, doubled error counts in span-metrics | record once, `record_exception=False` on the context manager |
| Business outcomes as ERROR | error-rate SLOs burn on fraud declines | outcome attribute, status UNSET |
| A batch job as the child of one request | one giant trace, or the other requests lose their link | new root plus links |
| A redaction rule that backtracks | one crafted attribute holds the exporting thread for a second | read each run of characters once; a timing test per rule |
| No limits | multi-KB spans, exporter timeouts, dropped batches | `SpanLimits` for the counts, a cut in the exporter for the length |
| The SDK's length limit (`OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT`) in front of a redactor | the first half of a card number or address at character 256 | redact first, cut afterwards |
| A redacted copy built without the original's counts | a truncated span looks complete: 0 dropped attributes instead of 9 | carry the dropped counts over |
| Regex-only card detection | order ids masked, real cards with spaces missed | digits with separators plus Luhn, as here |

## Real-world notes

* PCI DSS requirement 3 is about where the full card number is stored; teams that let it reach traces
  or logs either scrub at every hop or accept the backend into the cardholder-data environment.
* The Collector's `redaction` processor can also run in allow-list mode (`allow_all_keys: false`),
  which drops every attribute not listed: stricter, and the right default for data leaving your organisation.
* Links are how messaging and batch systems are traced at scale (lesson 04 uses them at the edge too); backends draw them as "follows from" references.
