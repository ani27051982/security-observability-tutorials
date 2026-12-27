# API security: broken object authorization, mass assignment, SSRF, headers and CORS, rate limiting

Author: Animesh Kumar Dubey

> Five lessons, each a vulnerable path and a fixed path in Python 3.13 (FastAPI) and Java 21
> (Spring Boot 4.2.1), with exploit tests that prove the attack works on one and is blocked on the other.
> `make test SECTION=security/api-security` from the repository root, or `make test` inside a lesson.
> Vulnerable endpoints bind to 127.0.0.1 and only ever run inside tests.

| Lesson | What it proves |
|---|---|
| [01 BOLA / IDOR](01-bola-idor/) | one customer token reads 15 foreign invoices on /vulnerable and none on /fixed; foreign and missing ids give the same 404; leaked UUIDs do not help; Postgres row-level security blocks the query that forgot the owner; parallel requests on one database connection keep their own rows |
| [02 mass assignment](02-mass-assignment/) | one body makes an admin with a verified e-mail and 1,000,000 in credit on /vulnerable, and a 422 naming each field on /fixed; Jackson's default of ignoring unknown fields; a `null` cannot erase a required field |
| [03 SSRF](03-ssrf/) | metadata credentials leak through /vulnerable; a string blocklist is bypassed by decimal, hex, short and IPv6-mapped spellings and by redirects; the allow-list with pinned, re-checked addresses stops all of them, including DNS rebinding; one time limit covers the whole fetch |
| [04 security headers and CORS](04-security-headers-and-cors/) | a suffix origin check, `null` and reflected credentials let three attacker origins read the account; the exact policy with `Vary: Origin` and seven API headers does not, also when a handler crashes |
| [05 rate limiting and abuse](05-rate-limiting-and-abuse/) | rotated X-Forwarded-For defeats a limiter keyed on it (0 of 200 refused vs 195), also as a second header line or inside one IPv6 /64; per-IP plus per-account buckets cut a sampled 10-minute stuffing run from 105 to 8 checked guesses; per-process limits double with two replicas, a Redis Lua bucket does not; exact Retry-After |

CI: [`.github/workflows/api-security.yml`](../../.github/workflows/api-security.yml) runs the Python unit
and regression tests, the Java builds, and the integration tests (the Python and Java apps as processes,
Postgres 18.7 and Redis 8.12.2 containers), with a 90% line-coverage gate.
