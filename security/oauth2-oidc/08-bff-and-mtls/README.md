# Backend-for-frontend (tokens never reach the browser) and mutual TLS between services

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI, httpx, `cryptography` 51 for the test CA, `ssl` for mTLS), Java 21 (Spring Boot 4.2.1 `oauth2Login`, SSL bundles, `keytool` for the test PKI), Keycloak 26.8.3. `make test` from this folder.

Builds on [03 OIDC login](../03-oidc-login/), [04 resource server](../04-resource-server/) and [06 refresh rotation](../06-refresh-rotation-and-token-exchange/). Related: [security headers and CORS](../../api-security/04-security-headers-and-cors/); in engineering-tutorials, [sticky sessions](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/scalability/sticky-sessions) (where a server-side session lives behind a load balancer) and [a Next.js cookie session](https://github.com/ani27051982/engineering-tutorials/tree/main/frontend/nextjs/v15/src/auth).

![The SPA holds only the __Host-bff cookie; the BFF holds access and refresh tokens, refreshes 30 s before expiry, protects POST /logout with a CSRF header, and calls the orders service with mTLS and a JWT](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml).*

```mermaid
sequenceDiagram
  participant B as Browser (SPA)
  participant F as BFF
  participant K as Keycloak
  participant O as Orders service (mTLS)
  B->>F: GET /bff/login
  F-->>B: 302 to Keycloak, Set-Cookie bff_tx (Lax, Path=/bff/callback)
  B->>K: sign in
  K-->>B: 302 /bff/callback?code&state
  B->>F: /bff/callback (bff_tx)
  F->>K: code + verifier + client secret
  K-->>F: access, refresh, ID token (kept in the server session)
  F-->>B: Set-Cookie __Host-bff (Secure, HttpOnly, SameSite=Strict, Path=/)
  B->>F: GET /bff/api/orders (cookie only)
  F->>O: TLS with the BFF's client certificate + Bearer access token
  O->>O: CA ok? SPIFFE id allowed? token valid? cnf thumbprint matches?
  O-->>F: orders
  F-->>B: orders (no token)
```

## The problem

**In the browser**, an access or refresh token in JavaScript (memory, localStorage, sessionStorage) belongs to any script that runs on the page: one XSS, one compromised npm dependency, one browser extension with page access. A refresh token stolen this way works from the attacker's machine for days. HttpOnly cookies cannot be read by script, but a cookie that *is* the token is sent cross-site unless restricted, and its size and lifetime are the token's.

The BFF keeps all tokens on the server. The unit test collects every response the browser receives during login, `/bff/me` and `/bff/api/orders`, and checks that none contains the access token, the refresh token or the ID token. The integration test does the same with real Keycloak tokens (no `eyJ` anywhere).

**Between services**, a bearer token is enough to call an API: whoever copies it from a log or a proxy can replay it. With mutual TLS, the orders service only completes a handshake with clients holding a certificate from our CA, authorizes by the certificate's identity, and can bind the token to the certificate (`cnf.x5t#S256`, RFC 8705): a copied token without the BFF's private key is a 401.

## When to use it and when not to

**Use a BFF** for any SPA that calls APIs with user tokens and is served from a domain you control. RFC 10017 (OAuth 2.0 for Browser-Based Applications, August 2026) lists its patterns in decreasing order of security, and the BFF comes first.

**Skip it** for public data with no user tokens, or when the SPA and the API are one server-rendered app (it already is a BFF).

**Use mTLS** between services you operate (a service mesh does it for you: Istio, Linkerd), for client authentication to the IdP (RFC 8705 `tls_client_auth`), and where bearer tokens must be sender-constrained. It needs a CA, rotation and short-lived certificates; with a few services and no mesh, private_key_jwt or DPoP are lighter ways to bind tokens.

## Requirements

**Functional (BFF)**

* Confidential OAuth client (`orders-bff`) with PKCE; state and nonce; ID token signature, issuer, audience, nonce.
* Login transaction cookie `bff_tx`: `Secure; HttpOnly; SameSite=Lax; Path=/bff/callback` (it must survive the cross-site redirect back from the IdP).
* Session cookie `__Host-bff`: `Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain` (the `__Host-` prefix makes browsers enforce the last two).
* `/bff/api/orders` refreshes the access token when less than 30 s is left, keeps the rotated refresh token, and ends the session with 401 if the IdP refuses it (`invalid_grant`). Requests that arrive together share one refresh.
* An IdP that gives no usable answer (refused connection, timeout, 5xx, 429, `invalid_client`, an error page instead of JSON) is a 503 with `Retry-After`; the session stays. Requests that waited for that refresh get the 503 at once.
* A login that is not finished within 600 s and a session that nobody used for 30 minutes are dropped, with their tokens.
* An orders service that is unreachable, silent for 10 s or answers with something else than JSON is a 502.
* `POST /bff/logout` requires `X-CSRF: 1` and `Origin` equal to the app's origin.

**Functional (mTLS)**

* The orders service requires a client certificate from our CA (TLS 1.2+), authorizes by SPIFFE URI SAN (`spiffe://secobs.test/bff`), verifies the bearer token, and enforces `cnf.x5t#S256` when present (and requires it with `require_bound=True`).
* Certificates are made at test time: Python with `cryptography` (EC P-256, one day, SKI/AKI), Java with `keytool` (PKCS12, random store password per run).

**Non-functional**: Python 100% line coverage, Java 95%.

## How it works

**Cookies** (`python/oauth_bff_mtls/bff.py`):

```python
resp.set_cookie(TX_COOKIE, state, max_age=600, path="/bff/callback", secure=True, httponly=True, samesite="lax")
...
sessions[sid] = {"sub": ..., "id_token": ..., "access_token": ..., "refresh_token": ..., "expires_at": ..., "lock": ...,
                 "last_seen": ...}
resp.set_cookie("__Host-bff", sid, path="/", secure=True, httponly=True, samesite="strict")
```

Why two cookies: a `Strict` cookie is not sent on the cross-site navigation from Keycloak back to `/bff/callback`, so the login transaction needs its own `Lax` cookie scoped to that one path. Spring keeps the authorization request *in* the session, so the Spring BFF's session cookie must be `Lax` (`server.servlet.session.cookie.same-site: lax`); it compensates with Spring's CSRF tokens (`csrf(c -> c.spa())`). Both choices are tested: [golden/cookies.json](tests/regression/golden/cookies.json) for Python, `theSessionCookieIsSecureHttpOnlyAndLax` on a real Tomcat for Java.

**CSRF**: a cross-site form cannot set a custom header, and a cross-site `fetch` with one triggers a CORS preflight that the BFF does not answer:

```python
if request.headers.get("x-csrf") != "1" or request.headers.get("origin") != cfg.app_origin:
    return JSONResponse({"error": "missing CSRF header or foreign Origin"}, 403)
```

**One refresh at a time per session.** A page that loads three lists sends three requests together, and after a pause all three find the access token expired. If each one refreshed, all would send the same refresh token. It works once: the realm rotates it, takes the second use for theft (lesson [06](../06-refresh-rotation-and-token-exchange/)) and ends the session, so the user is signed out by their own page. The BFF therefore refreshes under a lock kept in the session, and looks again once it holds it:

```python
async with s["lock"]:
    if sid not in sessions:  return False      # the refresh before us was refused, or the user logged out
    if expiring(s):          ...               # still due: refresh; otherwise use the tokens the first request got
```

**A refresh that fails is not always the end of the session.** Only `invalid_grant` says that: the refresh token is expired, revoked or used before. The user has to sign in again, so the answer is 401 and the session is gone. When the IdP is down or its load balancer answers 502, the refresh token is still good, and signing everybody out would turn a short outage into a login storm. That is a 503, and the next request tries again. The lock needs care here: without it, five waiting requests would each start their own attempt, one 10 s timeout after another, and the last would answer after 50 s. So a request that finds, once it holds the lock, that the refresh it waited for failed gives the same answer immediately:

```python
outages = s["outages"]                         # before the lock
async with s["lock"]:
    ...
    if s["outages"] != outages:  raise IdpUnavailable(...)      # it failed while we waited
```

In Java, Spring turns both cases into a `ClientAuthorizationException`; `BffController` looks at its error code, and the refresh request has a timeout of its own (`app.oidc.timeout`), because Spring's default has none. One case stays: if the IdP rotated the token and only its answer was lost, the next refresh counts as reuse and the user signs in again.

Without the lock, five parallel requests against Keycloak answer 200 once and 401 four times. Spring's `DefaultOAuth2AuthorizedClientManager` has the same gap (it loads, refreshes and saves without a lock), so `BffConfig.oneAtATimePerUser` wraps it. The Java lock is per user name because Spring's in-memory store keeps one set of tokens per user, not per session; it exists only while that user has requests waiting. Both locks live in one process: with several instances, keep the lock where the sessions are (for Redis, a key set with `NX` and an expiry) or send a session to one instance.

**mTLS server** (`mtls.py`): the standard library server, because it can read the peer certificate per connection (ASGI servers do not pass it to the app):

```python
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_verify_locations(ca); ctx.verify_mode = ssl.CERT_REQUIRED
...
der = self.connection.getpeercert(binary_form=True)
if spiffe_id(der) not in srv.allowed:                       return 403
bound = (claims.get("cnf") or {}).get("x5t#S256")
if bound is not None and bound != thumbprint(der):         return 401 "token is bound to another certificate"
```

The handshake runs in the thread of its connection, with a timeout (`do_handshake_on_connect=False`). By default Python does it while accepting, so one client that opens a TCP connection and says nothing (a port scan, a health check) stops the service for everybody.

**mTLS client, Java**: an SSL bundle named `bff` (PEM files in production, PKCS12 in the test), turned into the JDK `HttpClient`'s `SSLContext`, under the RestClient that the OAuth interceptor decorates:

```java
b.sslContext(bundles.getBundle("bff").createSslContext());
JdkClientHttpRequestFactory http = new JdkClientHttpRequestFactory(httpClient(...));
http.setReadTimeout(timeout);                   // app.orders-timeout: neither client has one by default
RestClient.builder().baseUrl(ordersUrl).requestFactory(http).requestInterceptor(oauth).build();
```

Outcomes, from [golden/mtls.json](tests/regression/golden/mtls.json): the BFF's certificate gets 200; a valid certificate for `batch` gets 403 "caller not allowed"; a certificate from another CA, or none at all, never completes the handshake (the server reads no HTTP request).

A detail the tests surfaced: **Python 3.13 verifies certificates with `VERIFY_X509_STRICT`**, which rejects a leaf certificate without the Authority Key Identifier extension ("Missing Authority Key Identifier"). Home-made CAs from older scripts fail here; `certs.py` adds SKI and AKI.

**Certificate-bound tokens** are shown with tokens signed in the test. Keycloak issues them too (client option `tls.client.certificate.bound.access.tokens`) when the client authenticates to the token endpoint over mTLS, which needs Keycloak itself on HTTPS with client certificates; that setup is out of scope for this lesson's Keycloak in `start-dev`.

## Run it

```bash
make test
make certs                        # CA, server and BFF certificates in /tmp/oauth2-oidc-08-pki
make -C .. keycloak
make orders-mtls &                # https://127.0.0.1:8448
make run                          # http://127.0.0.1:8408/bff/login
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_bff_mtls_unit.py` | unit | cookie flags; no token in any browser response; refresh 30 s before expiry with rotation kept; parallel requests share one refresh, also when it is refused, and sessions do not wait for each other; refused refresh ends the session; an IdP that is down is a 503 that keeps the session, once for all waiting requests; abandoned logins and idle sessions are dropped; CSRF header and Origin; bad ID tokens; mTLS: a silent client does not block the others, no cert, foreign CA and expired cert fail the handshake, another service is 403, the client refuses an unknown server, `cnf` binding enforced; BFF to orders over real mTLS |
| `tests/regression/test_bff_mtls_regression.py` | regression | cookie names and attributes; the mTLS outcome table |
| `tests/integration/test_bff_keycloak_mtls.py` | integration | alice signs in to the Python BFF through Keycloak, reads orders over mTLS (the service verifies her Keycloak token by JWKS), sees no token; five parallel requests with an expired token keep her session although the realm allows no reuse; the Spring BFF does the same with PEM files from the Python CA |
| `java/.../BffTest.java` | unit (Java) | `BFFSESSION` is Secure, HttpOnly, Lax on Tomcat; login with PKCE; `/api/orders` over mTLS with a keytool PKI carries alice's token; no token in responses; parallel requests with an expired token share one refresh; a refused refresh is a 401 that ends the session, an unavailable or silent IdP a 503 that does not; users do not wait for each other; the 30 s margin; logout needs the CSRF token; upstream errors and a silent orders service are 502 |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Session cookie `Strict` with Spring's session-stored authorization request | `authorization_request_not_found` after every login | `Lax` plus CSRF tokens, or a separate path-scoped transaction cookie (the Python BFF) |
| BFF serves the API on another site | `SameSite` and `__Host-` no longer apply as planned | serve SPA and BFF from the same site |
| Concurrent refreshes from two tabs | refresh token reuse: Keycloak revokes the session (lesson 06) | one refresh at a time per session (the lock above; in the shared store when there are several instances) |
| Every failed refresh ends the session | an IdP restart signs all users out, and all sign in again at once | end it only on `invalid_grant`; 503 with `Retry-After` for everything else |
| Tokens of sessions nobody ends | most users close the tab instead of logging out, and their refresh tokens pile up on the server | an idle timeout on the session, and one on unfinished logins |
| Session store in one process | logged out on every deploy or scale-out | shared store (Redis) with the tokens encrypted at rest |
| Certificates that never expire | a stolen key works forever | short-lived certificates (a day here) with automatic rotation |
| Authorizing by CN | any certificate from the CA with a matching CN passes | URI SAN (SPIFFE) allowlist |

## Real-world notes

* A service mesh (Istio, Linkerd) gives every pod a SPIFFE certificate rotated every few hours and does the mTLS shown here in the sidecar; the application still authorizes the caller identity the mesh passes on (an `x-forwarded-client-cert` header or the mesh's authorization policy).
* The BFF is also where you put token lifetime handling for the SPA: the browser sees a session that lasts as long as the refresh token family, and never deals with 401s from expired access tokens.
* Duende BFF (.NET), Spring Cloud Gateway's `TokenRelay` and oauth2-proxy are off-the-shelf BFFs; the checks above (cookie flags, CSRF, no tokens in responses) are what to verify on any of them.
