# Service-to-service tokens with client credentials: one cached token, renewed before it expires

Author: Animesh Kumar Dubey

> Python 3.13 (httpx 0.29, asyncio), Java 21 (Spring Boot 4.2.1, `OAuth2AuthorizedClientManager`, `OAuth2ClientHttpRequestInterceptor`), Keycloak 26.8.3, and the orders API of [lesson 04](../04-resource-server/). `make test` from this folder.

Builds on [01](../01-flows-and-when-each-fits/) (when client credentials fit) and [04](../04-resource-server/) (the API it calls). Next: [06](../06-refresh-rotation-and-token-exchange/) for calls that must carry the *user's* identity. Related in engineering-tutorials: [the API gateway pattern](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/api-gateway).

![The reporting job's token provider caches one token and renews it at 270 s of 300; the orders client adds it to every call, drops it on a 401 and retries once, never retries a 403](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml).*

```mermaid
sequenceDiagram
  participant J as Reporting job
  participant P as Token provider (cache + lock)
  participant K as Keycloak /token
  participant A as Orders API
  J->>P: token()
  P->>K: grant_type=client_credentials (Basic reporting-job:secret)
  K-->>P: access_token, expires_in 300, scope orders.read
  loop until 270 s (max(30 s, 10%) before exp)
    J->>P: token() → cached
    J->>A: GET /orders, Bearer
  end
  A-->>J: 401 invalid_token (key rotated, token revoked)
  J->>P: invalidate, token() → new one, retry once
```

## The problem

A job that calls an API a few times a second gets this wrong in four common ways, each measured here:

| Mistake | Measured cost | Fix in this lesson |
|---|---|---|
| a new token per call | 360 token requests for 360 calls in an hour; the IdP becomes part of every request's latency and availability | cache: **14** requests per hour at a 300 s lifetime, **2** at 3600 s ([golden/renewals.json](tests/regression/golden/renewals.json)) |
| renew exactly at `exp` | a request that leaves with 1 s left arrives with an expired token | renew when less than `max(30 s, 10% of the lifetime)` is left: at 270 s for 300 s tokens, 3240 s for 3600 s, 30 s for 60 s |
| no lock around the fetch | 100 concurrent requests at start-up send 100 token requests | one lock and a second check inside it: **1** request (unit test) |
| "give it every scope" | a leaked token can write | ask for what the job needs; Keycloak refuses the rest (`invalid_scope`) and the API refuses writes (403) |

## When to use it and when not to

**Use it** for calls made by a service on its own behalf: batch jobs, reconciliation, cache warmers, a service reading reference data.

**Do not use it** when the call is on behalf of a user: the API then sees `service-account-reporting-job` instead of alice, and per-user rules (lesson 07) cannot work. Exchange the user's token instead (lesson 06).

**Prefer a stronger credential than a shared secret** where the platform allows it: `private_key_jwt` (RFC 7523 client assertion), mTLS client authentication (RFC 8705, lesson 08), or a workload identity your platform issues. A client secret is a password for a machine; rotate it and keep it in a secret store (see [the secrets section](../../secrets/)).

## Requirements

**Functional**

* `ClientCredentialsProvider.token()` returns a cached token until less than `max(skew, 10% of lifetime)` is left; one fetch at a time; `invalidate(token)` forgets it.
* Client authentication with `client_secret_basic` (the secret in the `Authorization` header, never in the form body or a URL).
* Token errors raise `TokenError(status, error, description)` with the OAuth error code. If renewal fails while the old token is still valid, that token is served and the IdP is tried again every 5 s.
* `/report` answers 502 when the orders API or the token endpoint refuses, fails, answers with something else than JSON or does not answer within 10 s.
* `OrdersClient`: on 401 with `error="invalid_token"`, drop the token and retry once; never retry a 403.
* The Java job does the same with Spring: `ClientCredentialsOAuth2AuthorizedClientProvider` (`clockSkew` 30 s), and the `RestClient` interceptor's failure handler removes the cached client on a 401.

**Non-functional**

* Unit tests run on a clock the test moves and an in-process token endpoint; no sleeps.
* Python 100% line coverage, Java 100%.

## How it works

**Python** (`python/oauth_client_credentials/tokens.py`):

```python
def _fresh(self) -> bool:
    c = self._cached
    if c is None:
        return False
    margin = max(self.skew_s, 0.1 * c.lifetime)
    return self.clock() < c.expires_at - margin

async def token(self) -> str:
    if self._fresh():
        return self._cached.value
    async with self._lock:
        if not self._fresh():                 # someone else may have fetched while we waited
            ...                               # renewal failed, token still valid: serve it, retry in 5 s
            self._cached = await self._fetch()
        return self._cached.value
```

`expires_at` uses the client's own monotonic clock plus `expires_in`, not the token's `exp`: the client may not be able to read the token (opaque tokens), and its clock may differ from the IdP's.

**Java** (`java/.../ClientConfig.java`):

```java
manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
        .clientCredentials(c -> c.accessTokenResponseClient(tokenClient).clockSkew(skew).clock(clock))
        .build());
OAuth2ClientHttpRequestInterceptor oauth = new OAuth2ClientHttpRequestInterceptor(manager);
oauth.setAuthorizationFailureHandler(OAuth2ClientHttpRequestInterceptor.authorizationFailureHandler(service));
RestClient.builder().baseUrl(ordersUrl).requestFactory(http(timeout)).requestInterceptor(oauth).build();
```

Spring's interceptor removes the cached token on a 401 but does not retry the request; the Java test shows the call after the 401 using a new token.

**Least privilege at the IdP.** `reporting-job` has `orders.read` as a *default* client scope and nothing else. Keycloak's answers, from the integration test:

| Request | Answer |
|---|---|
| no `scope` parameter | 200, scopes `orders.read`, `profile`, `email` (in varying order), `aud` contains `orders-api`, `expires_in: 300` |
| `scope=orders.read orders.write` | 400 `invalid_scope` "Invalid scopes: orders.read orders.write" |
| wrong secret | 401 `unauthorized_client` |
| POST /orders at the API with its token | 403 `insufficient_scope` |

## Run it

```bash
make test
make -C .. keycloak
make -C ../04-resource-server run &     # orders API on :8404
make run                                # reporting job on :8405
curl -s localhost:8405/report           # {"orders": 1, "token_requests": 1, ...}
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_client_credentials_unit.py` | unit | 50 calls, 1 token; 100 concurrent callers, 1 token request; renewal at 270 / 3240 / 30 s for 300 / 3600 / 60 s tokens; Basic auth; OAuth error codes surfaced; 401 retried once, second 401 and 403 not retried; the old token bridges an IdP outage, unless the API refused it meanwhile; outages are a 502 |
| `tests/regression/test_client_credentials_regression.py` | regression | an hour of calls every 10 s: token requests and renewal times per lifetime |
| `tests/integration/test_client_credentials_keycloak.py` | integration | Keycloak + lesson 04's API + this job as real processes: 5 reports, 1 token; write refused; 300 s tokens; greedy scope and wrong secret refused; the Spring job reads through its interceptor |
| `java/.../ReportingJobTest.java` | unit (Java) | 5 calls, 1 token, Basic auth; renewal at 275 s but not at 265 s; a 401 drops the token and the next call gets a new one; a 5xx, a hanging API and a failing token endpoint are a 502 |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| IdP slow or down | token fetch blocks requests | a timeout on the token request; the cached token keeps working until it expires, so renewing early leaves time to retry (Python; Spring's provider fails as soon as a renewal is due and fails) |
| Thundering herd at renewal | burst of token requests every 270 s per instance | the lock (one per process); jitter the margin across a large fleet |
| Token cached past revocation | 401 storm until expiry | invalidate on 401; the Python client also retries once, the Java job's next call gets a new token |
| Secret in the form body | it shows up in access logs that record POST bodies | `client_secret_basic` or a client assertion |
| One client for many jobs | a leak exposes every job's permissions; audit logs cannot tell jobs apart | one client per job, each with its own scopes |

## Real-world notes

* At 1,000 instances renewing every 270 s, the IdP sees about 3.7 token requests per second per client: plan its capacity for that, not for your request rate.
* Keep tokens in memory only. Writing them to a shared cache (Redis) lets instances share one token, but a leak of the cache becomes a leak of a live credential.
* Kubernetes and the clouds issue workload identities (projected service account tokens, IAM roles) that some IdPs accept as client assertions, removing the shared secret entirely; the provider code here stays the same, only `_fetch()` changes.
