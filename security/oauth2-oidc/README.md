# OAuth2 and OIDC: grants, PKCE, login, resource servers, service tokens, rotation, policy, BFF and mTLS

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI, httpx, PyJWT 2.15, Authlib 1.9 + joserfc, cryptography), Java 21 (Spring Boot 4.2.1, Spring Security 7.2), Keycloak 26.8.3 as the identity provider, Open Policy Agent 1.23.3. Every lesson has a Python and a Java version. Run one lesson with `make test` inside its folder, the whole section with `make test` here (or `make test SECTION=security/oauth2-oidc` from the root). CI: [.github/workflows/oauth2-oidc.yml](../../.github/workflows/oauth2-oidc.yml).

| # | Lesson | What it proves |
|---|---|---|
| 01 | [flows-and-when-each-fits](01-flows-and-when-each-fits/) | A decision table for code + PKCE, client credentials and device code; against Keycloak, implicit puts the access token in the URL fragment and password logs alice in with one POST, unless switched off, when both are refused; device polling honours `slow_down` (+5 s for every later poll) |
| 02 | [authorization-code-pkce](02-authorization-code-pkce/) | PKCE by hand (RFC 7636 vector); an intercepted code yields tokens without PKCE and `PKCE verification failed` with it; login CSRF logs the victim in as mallory without state; prefix-matched redirects send the code to `evil.example`; PKCE downgrade refused by Keycloak and the mini server |
| 03 | [oidc-login](03-oidc-login/) | Authlib and Spring sign alice in through Keycloak; nine ID token defects each refused on their own (iss, aud, azp, exp, iat, nonce, at_hash, key); userinfo for another `sub` refused; logout ends the Keycloak session, but a JWT access token stays valid until `exp` (300 s) |
| 04 | [resource-server](04-resource-server/) | JWKS-based validation in PyJWT and Spring; tokens without the audience, ID tokens, `alg: none` and HS256-with-the-public-key are 401 with RFC 6750 headers; Spring's default decoder downloads the JWKS once per unknown `kid` (20 for 20), the rate-limited source at most once per 30 s |
| 05 | [client-credentials](05-client-credentials/) | One cached token for many calls (100 concurrent callers, 1 token request; 14 tokens per hour at 300 s); renewal at 270 s; 401 retried once with a new token; Keycloak refuses scopes the client was not granted (`invalid_scope`) |
| 06 | [refresh-rotation-and-token-exchange](06-refresh-rotation-and-token-exchange/) | Replaying a rotated refresh token revokes the whole login, in Keycloak and in the mini token service; RFC 8693 exchange narrows bob's token to `aud inventory-api`; the requester must be in the subject's audience |
| 07 | [scopes-roles-fine-grained-authz](07-scopes-roles-fine-grained-authz/) | Scope (the app), role (the user) and a Rego policy (this user on this order); 32-case decision matrix; separation of duties beats a matching grant; OPA down means deny; Python and Java APIs give the same answers with Keycloak tokens |
| 08 | [bff-and-mtls](08-bff-and-mtls/) | The browser never receives a token (`__Host-bff` cookie: Secure, HttpOnly, Strict); refresh 30 s before expiry; CSRF header and Origin; mTLS with a test-time CA: foreign CA, no certificate and expired certificates fail the handshake, other services get 403, tokens bound to another certificate get 401 |

## The shared realm

All lessons use one Keycloak realm, [`_realm/oauth2-oidc-realm.json`](_realm/oauth2-oidc-realm.json), imported at container start (`start-dev --import-realm`). Every password and client secret in it is an obvious demo value (`dev-only-not-a-secret`, `dev-only-not-a-secret-<client>`), used only inside containers the tests start.

| Client | Type | Used in | Configured for |
|---|---|---|---|
| `flows-web` | public | 01, 02 | code + PKCE S256 required; implicit and password off |
| `flows-legacy` | public | 01, 02 | the same app with implicit and password on, PKCE not required |
| `flows-service` | confidential | 01 | client credentials only |
| `flows-tv` | public | 01 | device authorization grant |
| `oidc-web` | confidential | 03, 04 | OIDC login, PKCE, post-logout redirect |
| `orders-reader`, `orders-writer`, `reporting-job` | confidential | 04, 05 | service accounts with `orders.read` (and `orders.write`) |
| `orders-spa` | public | 06, 07 | user tokens with `region`, roles and optional order scopes |
| `orders-api`, `inventory-api` | confidential | 06 | audiences; `orders-api` may exchange tokens |
| `orders-bff` | confidential | 08 | the backend-for-frontend |

Users: `alice` (customer, eu), `bob` (support, eu), `carol` (support, us), `dave` (supervisor, eu). Client scopes `orders.read`, `orders.write`, `orders.refund` and `inventory.read` add the API's audience with an audience mapper. The realm rotates refresh tokens and allows no reuse (`revokeRefreshToken: true`, `refreshTokenMaxReuse: 0`), and access tokens live 300 s.

## Test levels

| Level | Needs | CI job |
|---|---|---|
| unit | Python; the `opa` binary for lesson 07's policy tests (skipped locally without it) | `checks` |
| regression | Python; `opa` for lesson 07 | `checks` |
| integration | Docker (Keycloak 26.8.3, OPA 1.23.3), Java 21 and Maven for the Spring jars | `integration` |

Unit tests never need Keycloak: keys are generated in the test and JWKS documents are served by a small HTTP server in the test process ([`_lib/oauth_testkit.py`](_lib/oauth_testkit.py)), or by a fake OpenID provider over ASGI. The integration tests start Keycloak **once per session** (the fixture in [`conftest.py`](conftest.py)); set `OAUTH2_OIDC_KEYCLOAK_URL` to reuse one you started with `make keycloak`.

The browser in the integration tests is httpx with a cookie jar that, like real browsers, sends `Secure` cookies to `127.0.0.1` over plain HTTP; it fills Keycloak's login form and presses Yes on its consent page. Keycloak accepts the loopback redirect URIs on any port (RFC 8252), so the apps run on free ports.

## Ports for the run targets

| Lesson | Python | Java |
|---|---|---|
| 01 | 8401 | 8401 |
| 02 | 8402 | 8412 |
| 03 | 8403 | 8413 |
| 04 | 8404 | 8414 |
| 05 | 8405 | 8415 |
| 06 | 8406 | 8416 |
| 07 | 8407 (OPA on 8181) | 8417 |
| 08 | 8408 (orders mTLS on 8448) | 8418 |

Keycloak from `make keycloak` listens on 127.0.0.1:8080.
