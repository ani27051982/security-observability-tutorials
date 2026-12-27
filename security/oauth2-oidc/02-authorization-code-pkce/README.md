# Authorization code with PKCE by hand: state, nonce, and the attacks they stop

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI, httpx, PyJWT 2.15), Java 21 (Spring Boot 4.2.1, Spring Security 7.2), Keycloak 26.8.3. `make test` from this folder; `make java` for the Spring version.

Builds on [01 flows](../01-flows-and-when-each-fits/). Next: [03 OIDC login](../03-oidc-login/) does the same with a library and every ID token check. Related: [JWT validation pitfalls](../../jwt/02-validation-pitfalls/) for the ID token's signature.

![The client keeps state, nonce and a 32-byte verifier, sends the S256 challenge to /authorize, gets code and state back, redeems the code with the verifier; the attacker's intercepted code, injected callback and redirect tricks are refused](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml). As a sequence:*

```mermaid
sequenceDiagram
  participant B as Browser
  participant C as Client (/login, /callback)
  participant AS as Authorization server
  B->>C: GET /login
  C->>C: state, nonce, verifier (32 random bytes)<br/>keep them server-side under oauth_tx
  C-->>B: 302 /authorize?code_challenge=S256(verifier)&state&nonce
  B->>AS: sign in
  AS-->>B: 302 /callback?code&state&iss
  B->>C: GET /callback (cookie oauth_tx)
  C->>C: state == stored state? (single use)
  C->>AS: POST /token code + code_verifier + exact redirect_uri
  AS->>AS: BASE64URL(SHA256(verifier)) == challenge?
  AS-->>C: access token, ID token (nonce)
  C->>C: ID token: signature, iss, aud, exp, nonce == stored nonce
```

## The problem

The code in `?code=...` travels through the browser, so it is visible to anything that can see the redirect: another app registered for the same custom URL scheme on a phone, a proxy log, a malicious browser extension. Three attacks follow, and each has a specific defence:

| Attack | Without the defence (measured) | Defence | With it |
|---|---|---|---|
| **Code interception**: a malicious app redeems the code with the public client_id | `tokens issued` | PKCE: the token request needs the verifier, which never left the client | 400 `PKCE verification failed` |
| **Login CSRF**: the attacker sends the victim to `/callback?code=<attacker's code>` | the victim's session is **mallory's** account (and their card number goes into it) | `state` bound to the browser's login transaction | 400 `state mismatch` |
| **Redirect manipulation**: a prefix-matched registration of `https://app.example` | code sent to `app.example.evil.example` and to `evil.example` (via `https://app.example@evil.example`) | exact string match of the registered URI | 400, and no redirect at all |
| **ID token replay**: an old ID token in a new token response | logged in as mallory | `nonce` sent in the request, required in the ID token | 400 `nonce mismatch` |

All rows are in [`tests/regression/golden/attacks.json`](tests/regression/golden/attacks.json).

## When to use it and when not to

**Use it** for every authorization code flow: public and confidential clients alike (OAuth 2.1, RFC 9700 2.1.1). For a confidential client PKCE also stops code injection, which client authentication alone does not.

**PKCE does not replace** `state`'s other job (carrying where to go after login), nor exact redirect matching (PKCE protects the code, not the error responses or the user being sent somewhere), nor the `nonce` when you consume ID tokens.

A finding worth reading twice: **PKCE in the client only helps if the server enforces it.** With the server's PKCE optional, a client that uses PKCE but skips the state check still got the victim logged in as mallory: the attacker simply sent a code issued *without* a challenge, and the client, having no login in progress, sent no verifier. Enforce PKCE per client at the server (`pkce.code.challenge.method: S256` in Keycloak), and keep `state`.

## Requirements

**Functional**

* PKCE: verifier of 43 to 128 characters from `[A-Za-z0-9-._~]` (32 random bytes = 43 characters, 256 bits); `S256` only; constant-time comparison. The RFC 7636 appendix B vector passes in Python and Java.
* The client keeps state, nonce and verifier server-side under a random transaction id (cookie `oauth_tx`, HttpOnly, SameSite=Lax), uses each once, and drops them after 600 s.
* The callback refuses a foreign state, redeems the code with the verifier and the exact redirect URI, and checks the ID token's signature (JWKS), `iss`, `aud`, `exp` and `nonce`.
* A mini authorization server whose checks can be switched off (`require_pkce`, `redirect_match`) so each attack can be shown working, then blocked.

**Non-functional**

* Every attack runs in-process in milliseconds (unit tests) and the server-side defences are shown in Keycloak too (integration).
* 100% Python line coverage; Java 95%.

## How it works

**PKCE by hand** (`python/oauth_pkce/pkce.py`, `java/.../Pkce.java`):

```python
def new_verifier(n_bytes: int = 32) -> str:
    return b64url(secrets.token_bytes(n_bytes))                        # 43 chars

def s256(verifier: str) -> str:
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())

def verify(verifier, challenge, method) -> bool:
    if not challenge or not verifier or method != "S256" or not is_valid_verifier(verifier):
        return False                                                     # plain is refused
    return hmac.compare_digest(s256(verifier), challenge)
```

**The token endpoint's checks, in order** (`authz_server.py`): the code is popped (single use), not expired (60 s), for this client, for this exact `redirect_uri`; then PKCE. One more check RFC 9700 asks for and many servers forgot: a `code_verifier` for a code issued *without* a challenge is refused (the **PKCE downgrade**, otherwise an attacker strips the challenge from the victim's request and injects the resulting code).

**The callback** (`client.py`):

```python
tx = pending.pop(request.cookies.get("oauth_tx", ""), None)        # this browser's login, once
if cfg.check_state and (tx is None or not hmac.compare_digest(q.get("state", "").encode(), tx["state"].encode())):
    return JSONResponse({"error": "state mismatch: ..."}, status_code=400)
form["code_verifier"] = tx["verifier"]
claims = jwt.decode(id_token, key, algorithms=["RS256"], audience=cfg.client_id, issuer=cfg.issuer, ...)
if not hmac.compare_digest(claims.get("nonce", ""), expected_nonce): raise LoginError("nonce mismatch")
```

**Spring Security** (`java/.../SecurityConfig.java`) does all of this once you ask for PKCE:

```java
resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
http.oauth2Login(o -> o.authorizationEndpoint(e -> e.authorizationRequestResolver(resolver)));
```

The Java test runs a full login against a provider in the test JVM: the redirect carries `code_challenge_method=S256`, `state` and `nonce`; the token request carries a `code_verifier` whose S256 equals the challenge; a callback with another state never reaches the token endpoint; an ID token with another nonce sends the user to `/login?error`.

**Keycloak's side** (integration, `flows-web` requires S256, `flows-legacy` does not):

| Token request | Keycloak's `error_description` |
|---|---|
| no verifier | `PKCE code verifier not specified` |
| wrong verifier | `PKCE verification failed: Code mismatch` |
| the same code twice | `Code not valid` |
| `redirect_uri` with another port than the authorization request | `Incorrect redirect_uri` |
| code of `flows-web` redeemed as `flows-legacy` | `Auth error: Found different client_id in clientSession` |
| verifier for a code issued without a challenge | `PKCE code verifier specified but challenge not present in authorization` |
| stolen code of `flows-legacy`, no PKCE | **tokens issued** |

`/authorize` with `callback.evil.example`, `/callback/../steal`, `127.0.0.1@evil.example` or another host: a 400 page "Invalid parameter: redirect_uri" and no `Location` header.

## Run it

```bash
make test           # all levels (Keycloak starts in Docker)
make unit           # the attacks, in-process, ~2 s
make java           # Spring login against a fake provider, PKCE verified
make -C .. keycloak && make run    # http://127.0.0.1:8402/login, sign in as alice / dev-only-not-a-secret
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_pkce_unit.py` | unit | RFC 7636 vector; 1,000 verifiers are 43 chars and unique; `plain`, short and foreign verifiers refused; every attack with the defence off and on; expired transactions and codes; ID tokens not signed by the server |
| `tests/regression/test_pkce_regression.py` | regression | the whole attack table matches `golden/attacks.json` |
| `tests/integration/test_pkce_keycloak.py` | integration | the hand-written client signs alice in through Keycloak; a forged callback is refused; Keycloak's PKCE, downgrade, redirect and client checks (table above) |
| `java/.../PkceLoginTest.java` | unit (Java) | Spring sends S256, state, nonce; sends a matching verifier; refuses another state and another nonce |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| State stored in a cookie *value* that the attacker can set | CSRF works again | store state server-side (or sign it) and bind it to the browser |
| State reused across logins | an old callback URL replays | pop the transaction: single use, 600 s at most |
| `plain` PKCE | the challenge in the authorization request *is* the verifier | S256 only (both servers here refuse `plain`) |
| Wildcard redirect URIs (`https://app.example/*`) | open-redirect chains leak the code | exact URIs; loopback is the only place a free port is fine |
| Redirecting authorization errors to an unverified `redirect_uri` | phishing via the IdP's domain | show an error page instead (both servers do) |
| PKCE optional on the server | login CSRF and injection still work for clients that forget | enforce per client |

## Real-world notes

* Mobile: use the system browser (ASWebAuthenticationSession, Custom Tabs) and claimed HTTPS links; custom URL schemes can be registered by any app, which is the interception scenario here.
* Keep the transaction server-side even in "stateless" apps: a few hundred bytes per login in Redis for 10 minutes is cheap next to debugging a login CSRF report.
* PAR (Pushed Authorization Requests, RFC 9126) moves the whole authorization request to a back-channel POST, so nothing in the front channel can be edited; Keycloak supports it per client. It complements PKCE, it does not replace it.
* The `iss` parameter on the callback (RFC 9207, Keycloak sends it) stops mix-up attacks when a client talks to more than one identity provider: check it against the provider you started with.
