# PII redaction: e-mails, cards and tokens masked before they leave the process

Author: Animesh Kumar Dubey

> Python 3.13 with structlog 26.1 (a processor); Java 21 with Spring Boot 4.2.1 (a structured-logging
> `ValueProcessor` registered through `logging.structured.json.customizer`). No containers: the integration test
> drives the real uvicorn process and the real Spring Boot jar. `make test`, `make java`.

Builds on [01-structured-json-logs](../01-structured-json-logs/) (one pipeline for every logger, which is what makes a
single redaction point possible) and [03-levels-and-sampling](../03-levels-and-sampling/) (DEBUG is where most leaks
start). Next: [05-shipping-and-querying-with-loki](../05-shipping-and-querying-with-loki/). Related in engineering-tutorials:
[log aggregation](https://github.com/ani27051982/engineering-tutorials/tree/main/designpatterns/java/microservices/logaggregation).

![Three groups of leak paths (whole request models; headers and query strings; exceptions and objects) go through a last processor that redacts by key and by pattern, so stdout never holds the raw values](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  A[log.info body=model] --> P
  B[headers, uvicorn access log<br/>?email=...&token=...] --> P
  C[exception message, repr, SDK %s args] --> P
  P[format_exc_info] --> R[redact_event<br/>by key, by pattern]
  R --> J[JSONRenderer] --> O[stdout]
```

## The problem

Nobody writes `log.info(password)`. Secrets reach logs sideways, and the unit test reproduces each way with freshly
generated values (an e-mail, a password, two test card numbers, a JWT, an API token, a database password):

| leak path | example in the lesson |
|---|---|
| a whole request model | `log.info("signup.received", body=body.model_dump())`: password and card number included |
| an object's `repr` / `toString` | `User(user_id=42, email='jane.doe...@example.com')` |
| a library's format arguments | `sdk.info("charging card %s for %s", card, email)` |
| all request headers | `Authorization: Bearer eyJ...`, `Cookie: session=...` |
| an exception message | `ValueError: card 5555555555554444 declined for jane...` inside the traceback |
| the server's access log | uvicorn prints `GET /search?email=...&token=... HTTP/1.1` |
| a connection string | `postgresql://orders:<password>@db:5432/orders` |
| free text | `issued eyJ... to jane...@example.com` |

Without redaction **all 7 values leak** (`test_without_redaction_every_secret_leaks`, and the same against the real
process). With it, none does. Once a secret is in a log it is in the shipper's buffer, the log store, its replicas
and backups, every export and every screenshot of a dashboard: deleting it later is a project, and under GDPR or
PCI DSS a reportable one. The only cheap place to remove it is inside the process, before the line is written.

## When to use it and when not to

**Use it** in every service, as a safety net, even with careful code: the paths above are mistakes reviewers miss.

**It is not a substitute for not logging data.** Redaction is pattern matching; it cannot recognise a home address,
a diagnosis or a name. Decide per event what to log (identifiers, not values: `user_id=42`, not the user), keep
request bodies out of INFO logs, and use redaction to catch what slips through. If a field must be correlated but not
read (an e-mail to count distinct users), log a keyed hash (HMAC with a secret key) instead of a mask.

## Requirements

**Functional (unit tests)**

- Values of secret-named keys (`password`, `token`, `api_key`, `authorization`, `cookie`, `card_number`, ...) are
  replaced, at any depth of nested dicts and lists.
- Inside any string: e-mails keep their first character and domain, with letters outside ASCII and with the `@` sent as
  `%40` too; Luhn-valid 13 to 19 digit card numbers keep their last four digits, whatever number stands next to them;
  JWTs, bearer/basic credentials, `user:password@`, `:password@` and `token@` in URLs and secret query parameters are
  masked, also when other text touches them (`jane@example.com_x.csv`).
- Look-alikes stay readable: a 16-digit order number that fails the Luhn check, timestamps, trace ids, and our own id
  fields (`trace_id`, `span_id`, `request_id`) which are never scanned.
- Tracebacks, third-party standard-library lines and objects' string forms are scanned too.
- Matching time grows linearly with the length of a value, whatever the value is, and no value escapes by being long.
- Redaction costs well under 500 microseconds per line (the test's bound, generous for shared CI runners; about 7 microseconds for a signup event on the machine this was written on).

**Non-functional (integration and regression tests)**

- The real uvicorn process and the real Spring Boot jar, driven over HTTP with fresh secrets, write none of them,
  uvicorn's own access log included; with `REDACT=0` the same run leaks every one.
- The redacted form of every line, and a pattern table, are golden files: a rule change shows up as a diff.

## How it works

**One place, last.** The redaction is the last processor before rendering, after `format_exc_info` turned the
traceback into a string, and it runs in the `ProcessorFormatter`, so it sees structlog events and foreign
standard-library records alike ([app.py](python/logs_redaction/app.py)):

```python
final = [structlog.stdlib.ProcessorFormatter.remove_processors_meta, structlog.processors.format_exc_info]
if redact:
    final.append(redact_event)  # last before rendering: sees the traceback and foreign lines too
```

**By key, then by pattern** ([redact.py](python/logs_redaction/redact.py)):

```python
def redact_value(value, key=None):
    if key is not None and SECRET_KEYS.match(key):
        return MASK
    if key in SAFE_KEYS:                       # trace_id, span_id, request_id, timestamp
        return value
    if isinstance(value, str):
        return redact_text(value)
    ...
    return redact_text(str(value))             # objects: scan what repr/str would print
```

The card rule only masks what passes the Luhn check, which is what keeps order numbers readable:

```python
DIGITS = re.compile(...)                       # 13 or more digits in groups of their own, not inside an id
def _cards(match):
    groups = match.group(0).split(" ")
    for i, group in enumerate(groups):         # a card is one to five groups
        for j in range(i, min(i + 5, len(groups))):
            digits += groups[j].replace("-", "")
            ... luhn_ok(digits) ...            # 16 digits before 15 before any other length
```

The run of digits is not the card. The first version checked everything between two words as one number, and
`4111 1111 1111 1111 12/27` is 18 digits that fail the check: the card was logged in full because its expiry month stood
next to it. Of 20,000 random cards with up to three numbers before and after them, 12,441 got through; now none does.

**Patterns that read the text once.** A log line carries text that callers chose, and the redactor runs inside their
request. The first version of these patterns started again at every word boundary: `a.a.a.a...` has one at every
character, each start read to the end of the text before it failed, and the cost grew with the square of the length.
CPU time per pattern for one string of its worst shape (Python 3.13; the time in Java 21 has the same growth):

| pattern, worst text | before: 8,000 / 16,000 / 32,000 characters | now: 32,000 characters | Java at 32,000, before and now |
|---|---|---|---|
| e-mail, `a.a.a.` | 51 / 203 / 825 ms | 0.6 ms | 6,887 ms, 0.8 ms |
| URL credentials, `a.a.a.` | 115 / 454 / 1,815 ms | 0.4 ms | 1,989 ms, 0.4 ms |
| JWT, `eyJaaaaa-eyJaaaaa-` | 5.7 / 23 / 136 ms | 1.3 ms | 547 ms, 0.6 ms |
| bearer, query parameter | at most 1.5 ms at 32,000, linear | unchanged | at most 1.5 ms, linear |
| card, `1234 1234 ` | at most 1.5 ms at 32,000, linear | 11 ms, linear (it tries more numbers) | 3.6 ms, linear |

The fix gives each run of characters one start instead of many. For e-mails a lookbehind does it; for JWTs an atomic
group finds the first possible start and never goes back for a later one, which would need the same text after it
anyway; URL credentials start at the literal `://`, because nothing before it decides whether there is a password:

```python
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@|%40)(?=[A-Za-z0-9.-]+\.[A-Za-z]{2,})")
JWT = re.compile(r"(?<![A-Za-z0-9_-])(?>([A-Za-z0-9_-]*?)eyJ)[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
URL_CREDENTIALS = re.compile(r"(://)(?:[^\s:/@]*:[^\s@/]+|[^\s:/?#@]+)@")  # redis://:password@host, https://<token>@host
```

(In the code every character class of `EMAIL` also has `\u0080-\U0010ffff`. That is every character above ASCII, not only the
letters: a dash like `—`, a no-break space or a whole Chinese sentence in front of an address is hidden with it. The other
mistake would show half a name.)

The tempting fix is a length limit, such as 64 characters before the `@` as in RFC 5321. In a redactor that is a leak:
a longer local part no longer matches and is logged in full. The domain is only looked at (`(?=...)`), because in
`a@b.com.x@c.com` it is also the start of the next address. The unit tests keep the slow patterns as a reference and
check on 30,000 generated strings that every character they mask is masked.

**No word boundary at the edges.** `\b` around a pattern looks tidy and leaks: letters, digits and `_` are all word
characters, so there is no boundary between `.com` and `_x`, and `jane@example.com_x.csv`, `jane@example.com1` and
`session_eyJ...` were logged in full by the first version. In the same way it asked for a user name in front of a URL
password, which Redis URLs usually do not have (`redis://:password@host`). The patterns now rely on the characters that
make a value recognisable (`@` and a dot, `eyJ` twice, `://` and `@`). The price is small: `tool@3.0.rc1` now reads as an
address and is logged as `t***@3.0.rc1`; `lodash@4.17.21`, `user@host` and `git@sha256:...` stay as they are.

Python has a trap of its own here: its `\w` and `\b` count the letters of every alphabet, those of Java and Go only
ASCII. `卡号4111111111111111` ("card number" in Chinese, which has no spaces) looked like one long id and was logged in
full, in Python only. The card and bearer rules now name the characters they mean.

**Java: a value processor on the structured log writer.** Spring Boot 4's `JsonWriter` lets a customizer process
every value it writes, with the member's path, which gives "by key" for free
([RedactingJsonCustomizer](java/src/main/java/dev/animesh/secobs/logging/redaction/RedactingJsonCustomizer.java)):

```java
members.applyingValueProcessor((ValueProcessor<Object>) (path, value) -> Redactor.redact(path.name(), value));
```

It runs for the message (after SLF4J substituted `{}` arguments), key-value pairs, MDC entries, nested maps and the
`error.stack_trace` string. One trap, found by the test: the processor also receives the writer's own nested objects
(`log`, `process`, `service`); turning those into strings produced invalid JSON, so
[Redactor](java/src/main/java/dev/animesh/secobs/logging/redaction/Redactor.java) passes `WritableJson`, maps and
collections through and lets the writer descend into them.

**The same value, written another way.** The patterns first knew an address as `jane@example.com` only. `josé@example.com`
passed, because `é` is no `[A-Za-z]`. Worse, almost every client sends the `@` of a query string as `%40`, so the access log
line this lesson is about kept `?email=jane.doe%40example.com`; the test missed it because it sent a raw `@`. And
`https://<token>@github.com` has a credential but no colon. When you test a redactor, send values the way real clients do.

In Java a pattern has one more trap: a greedy `(...){12,}` recurses once per repetition, and 32,000 digits in a log field end
in a `StackOverflowError`. The possessive form (`*+`) is a loop.

## Run it

```bash
make run-python                       # then:
curl -s -XPOST localhost:8000/signup -H 'content-type: application/json' \
  -d '{"name":"Jane","email":"jane@example.com","password":"x","card_number":"4111 1111 1111 1111"}'
REDACT=0 make run-python              # the same request, leaking
make test && make java
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| [test_redaction_unit.py](tests/unit/test_redaction_unit.py) | unit | all 7 generated values leak through 8 paths without redaction and none with it; masked fields keep their useful part; look-alikes survive; values glued to other text are masked; so are addresses with letters outside ASCII or `%40`, a token in front of a host, and a card next to another number; an address or URL password is, whatever stands next to it (20,000 generated neighbours); overhead bound; crafted text costs less than 15 times ordinary text of the same length, and 32 times the digits about 32 times the time; everything the earlier, quadratic patterns masked is still masked, up to 10,000 characters |
| [test_redaction_regression.py](tests/regression/test_redaction_regression.py) | regression | every redacted line ([redacted_lines.json](tests/regression/golden/redacted_lines.json)) and the pattern table ([pattern_table.json](tests/regression/golden/pattern_table.json)) |
| [test_redaction_integration.py](tests/integration/test_redaction_integration.py) | integration | the real uvicorn process (access log included, `@` sent as `%40`) and the real jar leak nothing; with `REDACT=0` uvicorn leaks everything |
| [RedactionTest.java](java/src/test/java/dev/animesh/secobs/logging/redaction/RedactionTest.java) | Java | the same paths over MockMvc with generated secrets; the stack trace, headers and SDK message are redacted; look-alikes stay |
| [RedactorCraftedTextTest.java](java/src/test/java/dev/animesh/secobs/logging/redaction/RedactorCraftedTextTest.java) | Java | the same bounds, the same comparison with the slow patterns and the same glued values for the Java regex engine |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Redaction before `format_exc_info` | the traceback would carry the card number | redact last, after every formatter step |
| Only our loggers are redacted | uvicorn's access line with `?token=` | redact in the formatter shared by all loggers |
| An object logged whole | `User(...)` repr with the e-mail | stringify unknown objects, then scan |
| A word boundary in the pattern | `jane@example.com_x.csv` and `redis://:password@host` passed through the first version | match on what the value looks like, not on what surrounds it |
| A second number next to a card | `4111 1111 1111 1111 12/27` failed the Luhn check as one 18-digit number | check each group and its neighbours, not the whole run |
| The value encoded or written with other letters | `jane%40example.com` in the access log, `josé@example.com` | list how each value travels and put every form in the corpus |
| Over-masking | `order 1234567890123456` stays (Luhn) | validate candidates (Luhn), exempt our own id fields |
| A crafted value makes a pattern backtrack | 32,000 characters of `a.a.a.` cost 2.6 s in Python with the first version of the patterns | one start per run of characters (lookbehind, atomic group, a literal to start at), no length limits, a timing test per pattern |
| Processor breaks the JSON | Java writer objects turned into strings (fixed, tested by parsing every line) | only transform scalar values |
| New secret shapes (a vendor's key format) | not covered by the patterns | add the pattern and a corpus entry; secret scanners' rule sets (gitleaks) are a good source |

## Real-world notes

- **Defence in depth.** Teams usually redact twice: in the process (this lesson) and again in the pipeline
  (the Collector's `redaction` and `transform` processors, Fluent Bit's `modify`/Lua filters), because not every
  process can be trusted to be configured right. The pipeline copy is the safety net for the safety net.
- **Allow-lists beat deny-lists** for structured fields: OpenTelemetry's `redaction` processor can keep only listed
  attribute keys. Patterns are still needed for free text and tracebacks.
- **Hash for joins, mask for reading.** `HMAC(key, email)` lets you count distinct customers or join two services'
  logs without anyone being able to read or brute-force the address (a plain SHA-256 of an e-mail is not anonymous).
- **Test it like a feature.** A corpus of generated secrets pushed through every code path, and a test that searches
  the entire output for them, is cheap and catches regressions a code review will not.
- **Access to logs is access to data.** Even redacted logs hold user ids, IPs and behaviour; restrict who can query
  them, set retention, and log who searched for what.
