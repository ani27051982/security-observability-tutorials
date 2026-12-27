# A02:2025 Security Misconfiguration: six settings that leak an app, the hardened values, and what a ZAP scan does and does not see

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, uvicorn 0.58), Java 21 (Spring Boot 4.2.1, Actuator), OWASP ZAP `zaproxy/zap-stable:2.17.1`, pytest 9, JUnit 5.
> `make test` from inside this folder (the integration level needs Docker for ZAP); `make java` for both Spring Boot modules.

Part of [OWASP Top 10](../). Builds on [A01 Broken Access Control](../a01-broken-access-control/) (there a missing line of code opened a route; here a setting does). [A04 Cryptographic Failures](../a04-cryptographic-failures/) continues with the HSTS header's job, keeping traffic encrypted. Related in engineering-tutorials: [Spring Boot 4](https://github.com/ani27051982/engineering-tutorials/tree/main/spring/spring-boot/spring-boot-4) (Actuator, error handling, configuration properties).

![A02 architecture: in the middle the probes, owasp_a02_attacks.py (login admin/admin, a crashing order, /debug/env and /docs, a foreign Origin, a header audit, an external entity) and a ZAP baseline scan. On the left the vulnerable settings (default password, debug and stack traces on, actuator exposure *, CORS * with credentials, no headers, external entities): 6 of 6 checks succeed. On the right the hardened settings, checked at startup: 0 of 6 succeed, errors carry only a correlation id, CORS answers 403 to evil.example. ZAP finds 10020, 10021, 10038 and 90022 on the vulnerable app and only 90022 on the fixed one.](docs/architecture.png)

*Rendered by [`tools/render_diagrams.py`](../../../tools/render_diagrams.py) from [`docs/architecture.yaml`](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  P[owasp_a02_attacks.py<br/>6 checks] -->|HTTP| V[vulnerable settings<br/>FastAPI debug=True, Boot include-stacktrace=always,<br/>exposure *, CORS *, no headers, XXE]
  P -->|HTTP| F[hardened settings<br/>checked at startup]
  Z[ZAP baseline 2.17.1] -->|spider + passive rules| V
  Z --> F
  V --> VR[6 of 6 succeed<br/>ZAP: 4 warnings]
  F --> FR[0 of 6 succeed<br/>ZAP: 1 warning, any HTTP 500]
  F -.->|correlation_id + stack trace| LOG[server log only]
```

## The problem

Nothing in the vulnerable apps is a bug in the business logic. The orders, the login and the XML import are the same lines of code in both versions; what differs is a handful of settings, each of which is the convenient value during development and a breach in production. Against the vulnerable apps the six checks in [`tests/owasp_a02_attacks.py`](tests/owasp_a02_attacks.py) get (recorded in [`golden/check_matrix.json`](tests/regression/golden/check_matrix.json)):

| Setting left on | Python | Java (Spring Boot 4) | What an attacker gets |
|---|---|---|---|
| Default credentials | `OWASP_A02_ADMIN_PASSWORD` defaults to `admin` | `lesson.admin.password=admin` | admin login on the first guess |
| Verbose errors | `FastAPI(debug=True)` | `spring.web.error.include-stacktrace=always`, `include-message`, `include-exception` | HTTP 500 with the traceback, the class names and the database URL with its password |
| Debug endpoints | `/debug/env`, `/docs`, `/openapi.json` | `management.endpoints.web.exposure.include=*`, `env.show-values=always`, heap dump switched on | the payment API key from the environment, the full API map, a heap dump with every secret in memory |
| CORS | `allow_origins=["*"]` + `allow_credentials=True` | `allowedOriginPatterns("*")` + `allowCredentials(true)` | both frameworks then **echo** `Origin: https://evil.example` with `Allow-Credentials: true`, so any site the victim visits can read their API answers |
| Security headers | none | none | no CSP, no `frame-ancestors`, no `nosniff`, no HSTS: clickjacking and MIME sniffing are open |
| XML parser | `feature_external_ges=True` | JDK `DocumentBuilderFactory` defaults | `<!ENTITY leak SYSTEM "file:///...">` returns the file in the response (XXE, part of this category since 2021, when it was numbered A05) |

The CORS row is the subtle one. `*` alone is safe-ish, because browsers refuse to send credentials to a wildcard. With "credentials allowed" added, Starlette switches from `*` to reflecting whatever origin asked. Spring refuses `allowedOrigins("*")` together with credentials, and the usual way around that exception, `allowedOriginPatterns("*")`, reflects every origin too. Reflecting is the most permissive policy possible.

## When to use it and when not to

**Use these settings when** the app is reachable by anyone you do not fully trust, which includes every staging environment with real data and every internal service behind a VPN that a phished laptop can reach.

- Fail closed at startup: a missing or weak secret, a wildcard origin with credentials, or debug mode in a production profile should stop the process, not log a warning.
- Keep one table of security headers and apply it in one filter or middleware, so every response, error pages included, carries it.
- Expose only `health` (and `prometheus` on a separate management port) from Actuator.
- Disable DTDs in every XML parser you construct, not only the ones you remember are exposed.

**Do not**

- Rely on a scanner to find these. ZAP's baseline (below) flags the missing headers and any HTTP 500, and misses the default password, the CORS reflection, the debug route and the XXE.
- Add security headers to JSON-only APIs and stop there; the CSP and frame rules matter for anything a browser renders, including error pages and the Swagger UI you thought was off.
- Put `debug=True`/`include-stacktrace` behind a "dev" profile that is selected by an environment variable with a dev default. Default to the production value; opt in to the dev one.

## Requirements

**Functional (checked by the tests)**

- Six checks succeed against both vulnerable apps and fail against both fixed apps (Python in-process and over HTTP; Java over HTTP against embedded Tomcat).
- Fixed apps refuse to start without an admin password, with one of 8 known defaults, with one shorter than 16 characters, or with `*` in the allowed origins.
- Fixed errors answer `{"error": "internal error", "correlation_id": ...}`; the same id, the stack trace and the database URL are in the server log and nowhere else.
- Eight security headers on every fixed response (`/`, JSON, errors), recorded in [`golden/response_headers.json`](tests/regression/golden/response_headers.json).
- A foreign origin gets no `Access-Control-Allow-Origin` (Python 400 on preflight, Spring 403); `https://shop.example` is allowed.
- An XML body with a `<!DOCTYPE>` is refused with 400 before any entity is resolved; plain XML still imports.
- ZAP baseline alert ids include [`golden/zap_alerts.json`](tests/regression/golden/zap_alerts.json) (vulnerable `10020, 10021, 10038, 90022`, fixed `90022`); the fixed app raises no header alert and nothing above low risk. ZAP's rules update over time, so newer informational or low alerts (10049, 90004 on GitHub's runner) may appear on both apps.

**Non-functional**

- Loopback only (`server.address=127.0.0.1`, uvicorn `--host 127.0.0.1`); no secret in a file: the payment key, database password and admin password are made up per test run.
- Unit and regression tests in under 1 s with 100% line coverage of both Python packages; each Java module at least 90% (JaCoCo). The integration test takes about 75 s, most of it the two ZAP scans.

## How it works

**1. Fail closed at startup.** The fixed apps check their own configuration before serving anything:

```python
# fixed/python/owasp_a02_fixed/app.py
def check_admin_password(password: str | None) -> str:
    if not password:
        raise InsecureConfiguration("OWASP_A02_ADMIN_PASSWORD is not set; there is no default")
    if password.lower() in KNOWN_DEFAULTS or len(password) < 16:
        raise InsecureConfiguration(...)
```

```java
// fixed/java/.../OrdersController.java: a bean constructor that throws stops the context
public OrdersController(@Value("${lesson.admin.password:}") String adminPassword, ...) {
    this.adminPassword = Hardening.checkAdminPassword(adminPassword).getBytes(UTF_8);
```

`StartupChecksTest.theApplicationDoesNotStartWithoutAnAdminPassword` starts the real Spring application without the property and asserts the root cause. The comparison itself is constant-time in both (`hmac.compare_digest`, `MessageDigest.isEqual`), and both compare bytes: `compare_digest` raises a `TypeError` for text with an accent in it, which would turn a wrong password into an HTTP 500.

**2. Errors.** Python turns debug off and registers a catch-all handler; Spring keeps `spring.web.error.include-*` at `never` (Boot 4 moved these from `server.error.*`) and adds an `@ExceptionHandler`:

```python
app = FastAPI(debug=False, docs_url=None, redoc_url=None, openapi_url=None)

@app.exception_handler(Exception)
async def generic_error(request, exc):
    correlation_id = uuid.uuid4().hex
    log.error("unhandled error correlation_id=%s path=%s", correlation_id, request.url.path, exc_info=exc)
    return JSONResponse({"error": "internal error", "correlation_id": correlation_id}, status_code=500, ...)
```

The vulnerable Python answer to `GET /api/orders/7` is a plain-text traceback ending in `ConnectionError: archive lookup failed for order 7 via postgresql://orders:<password>@db.internal:5432/orders`; the Java one is a JSON error with a `trace` field naming `OrdersController.order`. The fixed answer is 78 bytes of JSON with an id that support can search for. The Java catch-all needs a second, narrower handler: without it `GET /api/orders/abc` and a broken JSON body, both mistakes of the client, are answered 500 and logged as errors instead of 400.

**3. Debug endpoints.** Python simply has no `/debug/env` and turns off the generated docs. Spring exposes only `health`:

```properties
# vulnerable                                         # fixed
management.endpoints.web.exposure.include=*          management.endpoints.web.exposure.include=health
management.endpoint.env.show-values=always           management.endpoint.env.show-values=never
management.endpoint.heapdump.access=unrestricted
```

Spring Boot 4 already ships the heap dump endpoint with no access (the vulnerable test saw `threaddump` listed and `heapdump` missing until the property above was added), which is the kind of default that turns this class of mistake from "forgot to restrict" into "had to opt in".

**4. CORS: a list, never a pattern with credentials.**

```python
origins = [o.strip() for o in env.get("OWASP_A02_ALLOWED_ORIGINS", "https://shop.example").split(",") if o.strip()]
if "*" in origins:
    raise InsecureConfiguration("a wildcard origin is not allowed together with credentials")
```

```java
registry.addMapping("/**").allowedOrigins(origins.toArray(String[]::new)).allowCredentials(true)
        .allowedMethods("GET", "POST").allowedHeaders("Content-Type");
```

**5. Headers in one place.** One dictionary, one middleware (Python) or `OncePerRequestFilter` (Java), applied before the handler runs so error responses get them too. `form-action 'none'` is in the CSP because ZAP rule 10055 flagged its absence on the first scan: `form-action` is one of the directives that does not fall back to `default-src`.

**6. XML.** Refuse the `DOCTYPE` itself; that removes external entities, parameter entities and entity-expansion bombs in one rule:

```python
parser.setFeature(xml.sax.handler.feature_external_ges, False)
parser.setProperty(xml.sax.handler.property_lexical_handler, _NoDoctype())   # startDTD raises
```

```java
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
```

**7. What the scanner sees.** The integration test runs `zap-baseline.py` (spider for one minute, passive rules only) against both uvicorn servers:

| ZAP rule | Vulnerable | Fixed | Meaning |
|---|---|---|---|
| 10020 Missing Anti-clickjacking Header | Medium | - | no `X-Frame-Options` / `frame-ancestors` on `/` |
| 10021 X-Content-Type-Options Header Missing | Low | - | on `/` and `/api/orders/1` |
| 10038 Content Security Policy Header Not Set | Medium | - | on `/` |
| 90022 Application Error Disclosure | Low | Low | fires on the status line `HTTP/1.1 500` alone, so it stays on the fixed app |

Not found by the baseline: the default password, the reflected CORS origin, `/debug/env`, `/docs` and the XXE. They are found by the six targeted checks, which is why the lesson keeps both.

## Run it

| Target | What it does |
|---|---|
| `make test` | all Python tests; the integration level starts both apps and two ZAP scans (Docker) |
| `make unit` / `make regression` / `make integration` | one level |
| `make golden` | rewrite `check_matrix.json` and `response_headers.json` (the ZAP golden is edited by hand) |
| `make java` | `mvn verify` for both modules |
| `make run-vulnerable` / `make run-fixed` | uvicorn on 127.0.0.1:8201 / 8202 |
| `make run-java-vulnerable` / `make run-java-fixed` | Spring Boot on 127.0.0.1:8203 / 8204 |

```bash
curl -s localhost:8201/api/orders/7 | tail -3                                   # the traceback
curl -si -H 'Origin: https://evil.example' -H 'Cookie: s=1' localhost:8201/api/orders/1 | grep -i access-control
curl -s localhost:8203/actuator/env | head -c 300                                # Spring: the whole environment
```

## What the tests prove

| Test file | Level | What it proves |
|---|---|---|
| [`tests/unit/test_a02_exploits_unit.py`](tests/unit/test_a02_exploits_unit.py) | unit | 6 checks x 2 apps in-process; the traceback holds the database URL; the fixed error keeps details in the log under the correlation id; 6 weak passwords and `*` stop the fixed app from starting |
| [`tests/regression/test_a02_regression.py`](tests/regression/test_a02_regression.py) | regression | the check matrix and the exact response headers of `/` and `/api/orders/1` for both apps |
| [`tests/integration/test_a02_zap_baseline.py`](tests/integration/test_a02_zap_baseline.py) | integration | the same matrix over HTTP against uvicorn; every alert in `zap_alerts.json` still fires, and the fixed app raises no header alert and nothing above low |
| [`vulnerable/java/.../A02VulnExploitTest.java`](vulnerable/java/src/test/java/dev/animesh/secobs/owasp/a02/vuln/A02VulnExploitTest.java) | JUnit (real Tomcat) | admin/admin, stack trace with the database URL, `/actuator/env` with the payment key and a heap dump link, reflected CORS, no headers, XXE file read |
| [`fixed/java/.../A02FixedExploitTest.java`](fixed/java/src/test/java/dev/animesh/secobs/owasp/a02/fixed/A02FixedExploitTest.java) | JUnit (real Tomcat) | the same attacks fail; correlation id in body and log; actuator 404 except health; CORS 403; 8 headers; DOCTYPE refused; a malformed request is a 4xx, not a 500 |
| [`fixed/java/.../StartupChecksTest.java`](fixed/java/src/test/java/dev/animesh/secobs/owasp/a02/fixed/StartupChecksTest.java) | JUnit | weak passwords and wildcard origins rejected; the real application does not start without a password |

## Failure modes

| What breaks in production | How this lesson shows it | Fix |
|---|---|---|
| The dev profile ships | `debug=True` / `include-stacktrace=always` return the database URL with its password | production values as defaults; dev values opt-in; a startup check that refuses debug in production |
| A default credential survives the install | `admin`/`admin` works on the vulnerable apps | no default at all; refuse to start; rotate on first boot |
| Actuator or a debug route is exposed with the app | `/actuator/env` returns the payment key, `/debug/env` the environment | expose `health` only; put management on a separate port bound to localhost or the cluster network |
| "Allow all origins" plus cookies | both frameworks reflect `https://evil.example` with credentials | explicit origin list, checked at startup for `*` |
| Headers on some responses only | the fixed filter runs before the handler; the Python error handler adds the same table | one table, one filter, assert it in a test against an error response |
| A library parser with unsafe defaults | the JDK `DocumentBuilderFactory` reads `file:` entities with no setting changed | a factory method that hardens every parser; refuse `DOCTYPE` |
| The scanner report is green, so the app is "fine" | ZAP missed four of the six issues | targeted checks per known setting in CI, plus the scan for regressions in headers |

## Real-world notes

- **Configuration is code.** Teams that do this well keep the hardened values in a shared base (a Spring Boot starter, a FastAPI app factory) and test them like code: the header table, the Actuator exposure and the error shape are asserted in CI for every service, the way `response_headers.json` is here.
- **Startup checks beat runtime checks.** A service that will not start with a weak setting fails its deploy, and the deploy pipeline is where someone is looking. A warning in a log at startup is read by nobody.
- **Separate the management plane.** `management.server.port` on a different port that the ingress does not route, plus `health` only on the public port, removes a whole family of leaks even when someone later sets exposure to `*`.
- **Correlation ids are the trade.** Developers want stack traces in responses because they speed up debugging. A correlation id in the response and the trace in a searchable log gives them the same speed without giving it to everyone else.
- **Scanners are regression detectors.** A passive baseline costs about 30 s per app in CI and reliably catches a dropped header or a new verbose error page. It does not understand your auth, CORS or parsers; targeted tests do.
