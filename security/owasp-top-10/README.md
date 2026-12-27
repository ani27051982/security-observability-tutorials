# OWASP Top 10:2025, attacked and fixed

Author: Animesh Kumar Dubey

> Ten lessons, one per 2025 category. Each has a `vulnerable/` and a `fixed/` app in Python 3.13
> (FastAPI) and Java 21 (Spring Boot 4.2.1), and every attack is a test: it succeeds against
> `vulnerable/` and is blocked by `fixed/`, in pytest and in JUnit. The vulnerable apps bind to
> 127.0.0.1 and only ever run inside tests. `make test` inside a lesson.

| Lesson | What it proves |
|---|---|
| [A01 Broken Access Control](a01-broken-access-control/) | IDOR, path traversal, forced browsing, a missing role check and mass assignment all succeed, then return 404/400/401/403/422; four servers match one recorded attack matrix |
| [A02 Security Misconfiguration](a02-security-misconfiguration/) | default admin/admin, stack traces, debug endpoints and Actuator, reflected CORS, missing headers and XXE succeed, then fail; the fixed app will not start with weak settings; ZAP reports 4 warnings on vulnerable and 1 on fixed |
| [A03 Software Supply Chain Failures](a03-software-supply-chain-failures/) | real pip with `--extra-index-url` installs and runs the attacker's 99.0.0; a hash-pinned lock keeps the internal 1.0.0; routing, lock, Ed25519 signatures and rollback checks refuse a typosquat, a tampered mirror, and forged or old plugins |
| [A04 Cryptographic Failures](a04-cryptographic-failures/) | MD5 cracking, an ECB cut-and-paste to admin, a key in the source, and reset tokens predicted from `java.util.Random` (2 outputs) or Mersenne Twister (624) all work; Argon2id/bcrypt, AES-GCM, a required key and a CSPRNG block them |
| [A05 Injection](a05-injection/) | SQL UNION and login bypass on SQLite, H2 and PostgreSQL, a `pg_sleep` time-based probe, shell, Jinja2 and SpEL code execution, and LDAP `*` all succeed; parameters, an argv, data-only templates and escaped lookup plus bind block them |
| [A06 Insecure Design](a06-insecure-design/) | negative quantities, coupon reuse, a 10-request withdrawal race (40,000 paid out vs 4,000), no daily limit, shipping unpaid orders; fixed by request types, constraints and one conditional `UPDATE`; a payout that times out stays held and is asked again with the same reference |
| [A07 Authentication Failures](a07-authentication-failures/) | credential stuffing and enumeration, a username timing oracle (141 ms vs 1 ms), session fixation by cookie and `;jsessionid`, weak passwords, skippable MFA; fixed by throttle and lockout, a dummy hash, session id rotation, a `__Host-` cookie and enforced TOTP with a limit on wrong codes per user, not only per session |
| [A08 Integrity Failures](a08-software-and-data-integrity-failures/) | pickle and `ObjectInputStream` code execution, forged and replayed webhooks, swapped and rolled-back updates, a poisoned CI workflow; fixed by HMAC-signed JSON, a JEP 290 allowlist, signed webhooks, Ed25519-signed updates and `ci_audit.py` |
| [A09 Logging and Alerting](a09-security-logging-and-alerting-failures/) | CRLF-forged log lines, logged passwords, silent 403s; fixed by JSON security events and a detector; Loki LogQL queries and a Prometheus alert that fires |
| [A10 Exceptional Conditions](a10-mishandling-of-exceptional-conditions/) | auth that fails open when its dependency is down or slow, errors leaking a DSN, a pool drained by errors, a half-committed transfer; fixed by failing closed, an incident id, `finally`, and one transaction |

CI: [`owasp-a01-a05.yml`](../../.github/workflows/owasp-a01-a05.yml) and
[`owasp-a06-a10.yml`](../../.github/workflows/owasp-a06-a10.yml), each with a 90% line-coverage gate.
