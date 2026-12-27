# A resource server that validates JWT access tokens against the issuer's JWKS

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI, PyJWT 2.15 `PyJWKClient`), Java 21 (Spring Boot 4.2.1 resource server, Nimbus JOSE 10.11), Keycloak 26.8.3. `make test` from this folder; `make java` for Spring.

Builds on [03 OIDC login](../03-oidc-login/) (which validates ID tokens; this one validates access tokens). Next: [05 client credentials](../05-client-credentials/) calls this API, [07](../07-scopes-roles-fine-grained-authz/) adds roles and policy. Related: [JWT validation pitfalls](../../jwt/02-validation-pitfalls/), [JWKS rotation](../../jwt/01-anatomy-signing-and-jwks-rotation/); in engineering-tutorials, the [API gateway](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/api-gateway) where the same checks often sit.

![Callers send bearer tokens to the orders API, which validates them with keys from Keycloak's cached JWKS (one refetch per 30 s for an unknown kid), then checks the scope per endpoint](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml).*

```mermaid
flowchart LR
  T[Bearer token] --> H{alg RS256?}
  H -- no --> R401[401 invalid_token]
  H -- yes --> K[key by kid<br/>cached JWKS, refetch on new kid<br/>at most once per 30 s]
  K --> S{signature}
  S -- bad --> R401
  S -- ok --> C{iss, aud, exp/nbf ±30 s,<br/>typ = access token}
  C -- no --> R401
  C -- yes --> SC{scope for this endpoint?}
  SC -- no --> R403["403 insufficient_scope<br/>scope=orders.write"]
  SC -- yes --> OK[200 / 201]
```

## The problem

An API that accepts JWTs is only as strict as its least careful check. The usual gaps, each proven exploitable or refused by a test here:

* **No audience check**: a token Keycloak issued for *another* API (or the `account` console) works here. The integration test gets one from Keycloak in a single call: `orders-reader` without the `orders.read` scope receives `aud: "account"`.
* **ID token as access token**: an ID token is correctly signed by the same issuer; Keycloak marks it `typ: "ID"`. Refused.
* **Algorithm from the header**: `alg: none`, or `HS256` signed with the RSA *public key* as the HMAC secret (anyone has the public key). Refused before a key is chosen.
* **Key rotation**: a JWKS fetched once at start-up rejects every token after the IdP rotates. Fetching on every request turns the IdP into a dependency of every call. And refetching on every *unknown* `kid` lets anyone make your API hammer the IdP: the Java test counts **20 JWKS downloads for 20 forged tokens** with Spring's default `NimbusJwtDecoder.withJwkSetUri`.

## When to use it and when not to

**Use local JWT validation** when tokens are JWTs, latency matters, and a token being valid until `exp` after revocation is acceptable (lifetime 5 minutes here).

**Use introspection (RFC 7662)** instead when tokens are opaque, when revocation must take effect immediately (payments, admin APIs), or when the API must not learn claims it does not need. It costs a call to the IdP per request (cache by token hash for a few seconds).

**Do not** validate tokens in every microservice with different code: put it in one library or at the gateway, and pass the validated identity on (lesson 06's token exchange for the next hop).

## Requirements

**Functional**

* RS256 only; key by `kid` from the issuer's JWKS; issuer exact; audience contains `orders-api`; `exp`, `iat`, `iss`, `sub`, `aud` required; `nbf` honoured; 30 s leeway; Keycloak ID tokens (`typ: ID`) refused.
* `GET /orders` needs `orders.read`, `POST /orders` needs `orders.write`.
* RFC 6750 answers: 401 with `WWW-Authenticate: Bearer error="invalid_token", error_description=...`; no `error` when no token was sent (section 3.1); 403 with `error="insufficient_scope", scope="orders.write"`.
* Tokens only from the `Authorization` header (never `?access_token=`).
* JWKS cached 5 minutes; an unknown `kid` triggers at most one refetch per 30 s. While the JWKS endpoint is down, the last keys stay good for about one more hour (both caches are refilled with them for 5 minutes at a time), and a failed fetch is not repeated for 30 s either.

**Non-functional**

* Unit tests run without Keycloak: keys are generated in the test and the JWKS is served by an HTTP server in the test process, so the real `PyJWKClient` and the real `NimbusJwtDecoder` fetch it.
* Python 100% line coverage, Java 95%.

## How it works

**Python** (`python/oauth_resource_server/validator.py`):

```python
self.jwks = Jwks(s)      # PyJWKClient(cache_jwk_set=True, lifespan=300, cooldown_duration=30, timeout=5) + outage handling

header = jwt.get_unverified_header(token)
if header.get("alg") not in ["RS256"]:            raise InvalidToken(f"algorithm {header.get('alg')} not accepted")
key = self.jwks.get_signing_key(header.get("kid", ""))     # refetch on a new kid, at most once per 30 s
claims = jwt.decode(token, key.key, algorithms=["RS256"], audience="orders-api", issuer=s.issuer, leeway=30,
                    options={"require": ["exp", "iat", "iss", "sub", "aud"]})
if claims.get("typ", "Bearer") not in ("Bearer", "at+jwt"): raise InvalidToken("not an access token")
```

**Java** (`java/.../SecurityConfig.java`): the decoder is built on a Nimbus JWK source with a cache, a rate limit and outage tolerance, and a miss that Nimbus reports as an exception (a 500) becomes an empty key list (a 401):

```java
JWKSource<SecurityContext> source = JWKSourceBuilder.create(URI.create(jwksUrl).toURL())
        .cache(Duration.ofMinutes(5).toMillis(), Duration.ofSeconds(15).toMillis())
        .rateLimited(Duration.ofSeconds(30).toMillis()).outageTolerant(Duration.ofHours(1).toMillis())
        .refreshAheadCache(false).build();
NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(wrapped).jwsAlgorithm(SignatureAlgorithm.RS256)
        .jwtProcessorCustomizer(p -> p.setJWTClaimsSetVerifier(required)).build();     // exp, iat, iss, sub, aud must be there
decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(skew),
        new JwtIssuerValidator(issuer), audience(aud), accessTokenOnly()));
```

Spring's validators check the claims a token has, not that it has them: with `JwtTimestampValidator` alone, a correctly signed token **without `exp` never expires**. That is why the list of required claims is given to Nimbus.

URL rules map scopes: `.requestMatchers(GET, "/orders").hasAuthority("SCOPE_orders.read")`. Spring Security 7 adds `resource_metadata="…/.well-known/oauth-protected-resource"` (RFC 9728) to every challenge, so a client can discover which issuer this API trusts.

**Answers, from [golden/responses.json](tests/regression/golden/responses.json):**

| Token | Status | `WWW-Authenticate` |
|---|---|---|
| good, GET | 200 | |
| good, POST without `orders.write` | 403 | `error="insufficient_scope", error_description="needs scope orders.write", scope="orders.write"` |
| another issuer / audience | 401 | `error="invalid_token"` "token from another issuer" / "token is for another audience" |
| expired 31 s ago (leeway 30 s) | 401 | "token expired" |
| ID token (`typ=ID`) | 401 | "not an access token" |
| unknown `kid` | 401 | "unknown signing key" |
| no token | 401 | `Bearer realm="orders"` (no error code) |

**The rotation trade-off, measured.** Both libraries count the cooldown from the *last fetch*. A token signed with a key the IdP published 1 second ago is refused until the cooldown is over (Python test: refused, then accepted 1.1 s later with a 1 s cooldown; Java: refused inside the 30 s window, accepted by a decoder that has not fetched yet). Identity providers avoid this by **publishing the next key in the JWKS well before signing with it** (Keycloak keeps old and new keys active side by side): then a new `kid` is already in every cache.

## Run it

```bash
make test
make -C .. keycloak && make run     # orders API on :8404
TOKEN=$(make -s token | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -s localhost:8404/orders -H "Authorization: Bearer $TOKEN"
curl -si -XPOST localhost:8404/orders -H "Authorization: Bearer $TOKEN" -d '{}' | grep -i www-auth
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_resource_server_unit.py` | unit | every rejection above with keys made in the test and a JWKS over real HTTP; HS256-with-the-public-key and `alg: none` refused; 30 s leeway; one JWKS fetch for many tokens; rotation after the cooldown; 50 made-up kids cause no extra fetch; cached keys bridge an outage or an error page, but not for ever; a JWKS never seen is a 401; the challenge header stays well formed whatever the token contains |
| `tests/regression/test_resource_server_regression.py` | regression | status, error and header for every case |
| `tests/integration/test_resource_server_keycloak.py` | integration | Python **and** Java servers with Keycloak tokens: reader reads, cannot write; writer writes; no-audience token and ID token refused; tampered signature refused; Keycloak refuses a scope the client was not given (`invalid_scope`) |
| `java/.../ResourceServerTest.java` | unit (Java) | the same rejections, a token without `exp` included; RFC 9068 tokens accepted; cached keys bridge an outage; RFC 9728 metadata in the challenge; 20 unknown kids cause at most 1 refetch with the rate-limited source, and 20 with Spring's default |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| IdP rotates keys, API cached the JWKS forever | every request 401 after the rotation | cache with a lifespan and refetch on a new `kid` (both here) |
| Refetch on every unknown `kid` | a flood of junk tokens becomes a flood of JWKS downloads at the IdP | rate-limit refetches (30 s here) |
| JWKS endpoint down | new keys cannot be learnt, and when the cache expires every token is refused | keep serving the last keys for a bounded time (an hour here: longer, and a revoked key lives on); a 401 for unknown kids, not a 500 |
| Audience mapper missing in the IdP | every legitimate token 401 "another audience" | add the audience (here: a client scope with an audience mapper), never drop the check |
| Clock skew larger than leeway | intermittent "token expired" / "not valid yet" | NTP; 30 s leeway |
| Scope checked only at the gateway | an internal caller skips the gateway | check in the service too (or use mTLS between them, lesson 08) |

## Real-world notes

* Keycloak puts the audience in only when asked to: here a client scope `orders.read` carries an `oidc-audience-mapper` for `orders-api`, so asking for the scope is what makes the token usable at the API. Tokens without it say `aud: "account"`.
* RFC 9068 defines a JWT profile for access tokens with header `typ: at+jwt`; checking the type is the clean way to tell access tokens from ID tokens. Keycloak uses payload `typ` instead, so both are accepted here.
* Once keys are cached, local validation costs one RSA signature check per request and no network call; the JWKS fetch is the expensive part, which is why its cache and rate limit matter more than the verify.
* Short access tokens (5 minutes) plus refresh tokens (lesson 06) are the usual answer to "how do I revoke a JWT"; the JWT section's [short-lived tokens lesson](../../jwt/03-short-lived-tokens-and-revocation/) measures the trade-off.
