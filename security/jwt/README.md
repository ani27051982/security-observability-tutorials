# JWT: how tokens are built, broken, revoked, encrypted, and when not to use them

Author: Animesh Kumar Dubey

> Five lessons, each in Python 3.13 (FastAPI, PyJWT, joserfc), Java 21 (Spring Boot 4.2.1,
> nimbus-jose-jwt 10.11.1) and Node.js 22 (jose 6.3.1). `make test SECTION=security/jwt` from the
> repository root, or `make test` inside a lesson. Node: `npm ci && npm run coverage` in this folder.

| Lesson | What it proves |
|---|---|
| [01 anatomy, signing and JWKS rotation](01-anatomy-signing-and-jwks-rotation/) | HS256 by hand matches the library; HS256 / RS256 / ES256 / EdDSA sizes (258 to 557 chars) and speed; pre-publishing the next key and keeping the old one for TTL + skew + cache TTL (660 s) rotates with zero failed verifications; a kid flood causes 2 JWKS fetches, not 1,001; Python and Java verify each other's tokens |
| [02 validation pitfalls](02-validation-pitfalls/) | alg none, algorithm confusion, kid path traversal and kid SQL injection give `role: admin` on a naive validator and 401 on a strict one; missing exp/aud/iss, replay across audiences and tenants, and clock skew of 20 s vs 90 s |
| [03 short-lived tokens and revocation](03-short-lived-tokens-and-revocation/) | a stolen 1-hour token works 2,076 s on average after logout; a jti deny-list with TTL or a per-user version makes it 0 for one lookup per request; shared Redis vs per-process memory across two replicas; refresh rotation with reuse detection |
| [04 JWE](04-jwe/) | sign-then-encrypt hides the claims (898 vs 321 chars); an unsigned JWE encrypted to the public key fools a decrypt-and-trust consumer; RSA1_5 and CBC refused; joserfc tokens open in nimbus |
| [05 when not to use JWT](05-when-not-to-use-jwt/) | 55-byte session cookie vs 372 B to 11 KB tokens; Tomcat rejects an 11 KB token that Uvicorn accepts; a ban kills sessions now and JWTs never; the decision table, tested row by row |

CI: [`.github/workflows/jwt.yml`](../../.github/workflows/jwt.yml) runs the Python unit and regression
tests, the Java builds, the Node tests with c8 and the integration tests (Redis 8.12.2 and the Java apps
as processes), with a 90% line-coverage gate on each.
