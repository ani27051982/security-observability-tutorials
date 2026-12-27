# Refresh-token rotation with reuse detection, and RFC 8693 token exchange between services

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI, PyJWT), Java 21 (Spring Boot 4.2.1, Nimbus JOSE), Keycloak 26.8.3 (`revokeRefreshToken`, `refreshTokenMaxReuse: 0`, standard token exchange V2). `make test` from this folder.

Builds on [03](../03-oidc-login/) (where refresh tokens come from) and [04](../04-resource-server/)/[05](../05-client-credentials/) (service calls). Next: [07](../07-scopes-roles-fine-grained-authz/) decides *what* the exchanged identity may do. Related: [short-lived tokens and revocation](../../jwt/03-short-lived-tokens-and-revocation/).

![The client refreshes RT1 into RT2; an attacker replays RT1 and the whole family is revoked. orders-api exchanges bob's token at the token service for one with aud inventory-api and scope inventory.read](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml).*

```mermaid
sequenceDiagram
  participant C as Client
  participant X as Attacker (copy of RT1)
  participant AS as Token service
  C->>AS: refresh RT1
  AS-->>C: AT2 + RT2 (RT1 retired)
  X->>AS: refresh RT1
  AS->>AS: RT1 was already used: two parties hold this login
  AS-->>X: invalid_grant, family revoked
  C->>AS: refresh RT2
  AS-->>C: invalid_grant (the user signs in again)
```

```mermaid
sequenceDiagram
  participant O as orders-api (has bob's token, aud orders-api)
  participant AS as Token service
  participant I as inventory-api
  O->>AS: grant_type=token-exchange, subject_token=bob's, audience=inventory-api, scope=inventory.read (Basic auth)
  AS->>AS: subject sent to orders-api? audience allowed? scopes offered? may_act?
  AS-->>O: token: sub bob, aud inventory-api, azp orders-api, act {sub: orders-api}
  O->>I: GET /stock, Bearer (new token)
```

## The problem

**Refresh tokens** last hours to days, so a stolen one is worth more than an access token. Rotation alone (a new refresh token on every refresh) does not help if the server keeps accepting the old one. With reuse detection, the replay itself is the alarm, and the server cannot tell the thief from the client, so it ends the whole login. The scenario from [golden/theft.json](tests/regression/golden/theft.json):

| Step | Result |
|---|---|
| client refreshes RT1 | ok, gets RT2 |
| attacker replays the stolen RT1 | `refresh token reused: every token of this login is revoked` |
| client refreshes RT2 | `refresh token revoked` |
| attacker tries RT2 | `refresh token revoked` |

Keycloak does the same (integration): replaying RT1 gives `invalid_grant` "Maximum allowed refresh token reuse exceeded", and RT2 dies with it.

**Between services**, forwarding the user's token to the next API ("token relay") means every downstream API accepts tokens meant for someone else, and a compromise anywhere can replay the token everywhere. Token exchange gives each hop a token with its own audience and only its scopes.

## When to use it and when not to

| Use | When | Not when |
|---|---|---|
| Rotation + reuse detection | every refresh token held by a public client (SPA, mobile): OAuth 2.1 requires rotation or sender-binding | sender-constrained refresh tokens (DPoP, mTLS) already make a copy useless |
| Grace window (`grace_s`) | two tabs or a retry can legitimately present the same token within seconds | you prefer false alarms over letting a fast thief through (default here: 0) |
| Token exchange | a service calls another *on behalf of the user* and the next service checks per-user rules | the call is the service's own business (client credentials, lesson 05) |
| `act` claim | the next service must know who is acting (audit, "orders-api acting for bob") | Keycloak's standard exchange does not emit it: the integration test shows only `azp` |

## Requirements

**Functional (rotation)**

* Each refresh retires the presented token and issues a successor in the same family.
* Presenting a retired token revokes the family (all tokens of that login); other logins are untouched.
* Idle timeout (30 min since the token was issued) and absolute lifetime (10 h since the login).
* A token works only for the client it was issued to.
* Only SHA-256 hashes of refresh tokens are stored. The exception is the optional grace window (`grace_s`, off by default): to hand a second tab the same successor, the store must remember that token itself.

**Functional (exchange)**

* The subject token must be valid (signature, issuer) and issued **to the requester** (`aud` contains it). If not, the answer is `invalid_request`, the code RFC 8693 (section 2.2.2) requires for a subject token that is invalid or unacceptable.
* The audience must be one the requester may ask for (`invalid_target`), scopes must be ones that audience defines (`invalid_scope`), and a `may_act` claim, if present, must name the requester.
* The new token: same `sub`, `aud` = target, `azp` = requester, `act: {sub: requester}` nested over any earlier `act`, `exp` no later than the subject token's.

**Non-functional**: Python 100% line coverage, Java 96%.

## How it works

**Rotation** (`python/oauth_refresh_exchange/rotation.py`, `java/.../RefreshTokenStore.java`):

```python
rec = self.records.get(sha256(token))
if rec.client_id != client_id:             raise InvalidGrant("refresh token was issued to another client")
if self.families[rec.family].revoked:      raise InvalidGrant("refresh token revoked")
if rec.used_at is not None:
    if self.grace_s and now - rec.used_at <= self.grace_s and rec.successor:
        return rec.successor, rec           # two tabs at once: same successor
    self.revoke_family(rec.family)
    raise ReuseDetected(rec.family)
rec.used_at = now
successor = self._new(rec.family, ...)
```

In Java, `rotate` is `synchronized`: two concurrent presentations of one token are one success and one reuse, never two successes.

**Exchange** (`exchange.py`, `ExchangePolicy.java`):

```python
if requester not in aud:                         raise ExchangeError("invalid_request", "subject token was not issued to the requester")
if audience not in self.allowed_audiences.get(requester, set()): raise ExchangeError("invalid_target", ...)
if not wanted <= offered:                        raise ExchangeError("invalid_scope", ...)
act = {"sub": requester} | ({"act": subject["act"]} if "act" in subject else {})
return {..., "aud": audience, "azp": requester, "act": act, "exp": min(subject["exp"], now + 300)}
```

`sts.py` / `TokenService.java` put both behind `POST /token`: `refresh_token` for public clients (client_id in the form), token exchange for confidential ones (HTTP Basic), the subject token verified with the service's own key before any claim is read.

**Keycloak 26.8.3's standard token exchange**, as the integration test records it (bob signs in to `orders-spa` with `orders.read`, so his token has `aud: orders-api`):

| Exchange by | Parameters | Answer |
|---|---|---|
| `orders-api` | `audience=inventory-api`, `scope=inventory.read` | 200: `aud inventory-api`, `azp orders-api`, `preferred_username bob`, `scope` has `inventory.read` and not `orders.read`; no `act` |
| `orders-api` | `audience=inventory-api`, no scope | 400 "Requested audience not available: inventory-api" (the audience must come from a client scope of the requester) |
| `reporting-job` (exchange enabled, not in `aud`) | `audience=orders-api` | 403 `access_denied` "Client is not within the token audience" (RFC 8693 asks for `invalid_request` here, so a client must not rely on either code) |
| `inventory-api` (exchange not enabled) | `audience=orders-api` | 400 "Standard token exchange is not enabled for the requested client" |
| `orders-api` | `requested_token_type=...:refresh_token` | 400 "requested_token_type unsupported" |

A refresh token presented by another client: `invalid_grant` "Invalid refresh token. Token client and authorized client don't match".

## Run it

```bash
make test
make run       # mini token service on :8406 (POST /token)
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_refresh_exchange_unit.py` | unit | rotation; reuse revokes the family whichever party replays; other families untouched; idle and absolute lifetimes; grace window; every exchange rule and refusal; the `/token` endpoint with Basic auth (unknown clients and malformed headers are a 401), forged subject tokens, wrong token types |
| `tests/regression/test_refresh_exchange_regression.py` | regression | the theft scenario's log and the exact claims of an exchanged token (nested `act`, capped `exp`) |
| `tests/integration/test_refresh_exchange_keycloak.py` | integration | Keycloak's rotation and reuse detection (newest token dies too), client binding, and the exchange table above |
| `java/.../RefreshExchangeTest.java` | unit (Java) | the same rules, and the endpoint through MockMvc |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Rotation without reuse detection | a stolen token keeps working as long as the thief refreshes first | revoke the family on reuse |
| Network retry of a refresh | the client's own retry looks like reuse: user logged out | a short grace window, or idempotent refresh by request id |
| Two tabs refreshing at once (SPA) | same as above | one refresh at a time: a lock per session in the BFF ([lesson 08](../08-bff-and-mtls/)), `navigator.locks` between tabs, or a grace window |
| Refresh tokens stored in plaintext | a database dump is a set of live sessions | store hashes |
| Token relay instead of exchange | inventory accepts tokens meant for orders | exchange per hop, audience per service |
| Exchange without the audience check | any service can turn any token it sees into one for any other | "subject token issued to the requester", as both servers enforce |

## Real-world notes

* Keycloak's switch is realm-wide (`revokeRefreshToken`, `refreshTokenMaxReuse`); Auth0 and Okta offer per-application rotation with a configurable reuse interval, which is the grace window here.
* Sender-constrained refresh tokens (DPoP, RFC 9449, or mTLS, RFC 8705) make a stolen refresh token useless without a private key the client holds; with them, rotation is no longer required by OAuth 2.1.
* Exchanged tokens should be short-lived and cached per (user, audience) on the calling service; an exchange per incoming request doubles the IdP load.
