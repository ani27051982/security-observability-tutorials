# OpenID Connect login: every ID token check, userinfo, and logout that ends the IdP session too

Author: Animesh Kumar Dubey

> Python 3.13 with Authlib 1.9.12 (OAuth client) and joserfc 1.8 (JOSE), Java 21 with Spring Boot 4.2.1 `oauth2Login`, Keycloak 26.8.3. `make test` from this folder; `make java` for Spring.

Builds on [02 code + PKCE](../02-authorization-code-pkce/). Next: [04 resource server](../04-resource-server/) validates the *access* token. Related: [JWT anatomy and JWKS rotation](../../jwt/01-anatomy-signing-and-jwks-rotation/); in engineering-tutorials, the [cookie session of the Next.js app](https://github.com/ani27051982/engineering-tutorials/tree/main/frontend/nextjs/v15/src/auth) that this login would feed.

![The browser only holds a session cookie; the relying party runs login and callback, checks the ID token (alg, signature, iss, aud, azp, exp, iat, nonce, at_hash), calls userinfo and logs out through end_session with id_token_hint](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml).*

```mermaid
sequenceDiagram
  participant B as Browser
  participant RP as Web app (Authlib / Spring)
  participant OP as Keycloak
  RP->>OP: GET /.well-known/openid-configuration (issuer must match)
  B->>RP: /login
  RP-->>B: 302 auth?scope=openid profile email&state&nonce&code_challenge
  B->>OP: sign in
  OP-->>B: 302 /callback?code&state
  B->>RP: /callback
  RP->>OP: POST /token (client_secret_basic + code_verifier)
  OP-->>RP: id_token, access_token, refresh_token
  RP->>RP: alg, signature, iss, aud, azp, exp, iat, nonce, at_hash
  RP->>OP: GET /userinfo (Bearer access token)
  RP->>RP: userinfo.sub == id_token.sub
  RP-->>B: Set-Cookie sid (HttpOnly) → /me
  B->>RP: /logout
  RP-->>B: 302 end_session?id_token_hint&post_logout_redirect_uri
```

## The problem

OAuth gives an app an access token *to call an API*. It says nothing reliable about *who logged in*: "login with OAuth" by calling some `/me` API with whatever access token arrived lets an attacker log in as you with a token they got from *their* app (the confused deputy). OpenID Connect adds the ID token, a signed statement addressed to one client, and the login is only as good as the checks on it. Each row below is a token that was correctly signed or correctly delivered and must still be refused:

| Defect in the ID token | Refusal (from [golden/id_token_checks.json](tests/regression/golden/id_token_checks.json)) |
|---|---|
| issuer of another provider | `iss 'http://evil.test/realms/test' is not 'http://op.test/realms/test'` |
| audience of another client | `aud 'another-client' does not contain 'oidc-web'` |
| authorized party is another client | `azp 'x' is another client` |
| expired | `expired` |
| issued in the future | `issued in the future` |
| nonce of another login, or none | `nonce does not match this login` |
| at_hash of another access token | `at_hash does not match the access token` |
| signed with another key, same `kid` | `signature: bad_signature` |

Plus three outside the token: a discovery document for another issuer, a userinfo answer for another `sub`, and `alg: none` / `HS256` tokens (refused before any key is looked up).

## When to use it and when not to

**Use it** whenever a server-side web app needs to know who the user is. Use a library (Authlib, Spring Security, oidc-client for .NET) for the protocol, and know which checks it does: Authlib's `CodeIDToken` does the list above; Spring does it without `at_hash` (its `OidcIdTokenValidator` checks the claims, its login provider the nonce), which OpenID Connect allows in the code flow (Core 3.1.3.8). This lesson writes the checks out so you can see them and test them.

**Not for** APIs (they get access tokens and validate them as in lesson 04), and not for single-page apps that would keep the tokens in JavaScript (lesson 08: put a BFF in front).

## Requirements

**Functional**

* Discovery fetched once and refused if its `issuer` differs from the configured one (OIDC Discovery 4.3).
* Authorization code + PKCE S256 + state + nonce; `client_secret_basic` (the secret goes in the header, not the form).
* ID token: RS256 only; key from the JWKS by `kid`, refetched once if the `kid` is new; `iss` exact; `aud` contains the client; `azp` is the client when present; `exp`/`iat` with 60 s leeway; `sub` present; `nonce` equals this login's; `at_hash` equals the left half of SHA-256 of the access token.
* Userinfo's `sub` must equal the ID token's (OIDC Core 5.3.2).
* A login that is not finished within 600 s is dropped.
* `/me` returns claims, never a token; `/logout` drops the local session first, then redirects to `end_session_endpoint` with `id_token_hint` and a registered `post_logout_redirect_uri`.

**Non-functional**

* Every check fails alone in a unit test against a fake provider; Keycloak's real tokens pass all of them.
* Python 100% line coverage, Java 100%.

## How it works

**Python** (`python/oidc_login/rp.py`): Authlib does the protocol, the checks are written out with joserfc.

```python
async with self.oauth() as client:   # AsyncOAuth2Client(..., code_challenge_method="S256", token_endpoint_auth_method="client_secret_basic")
    url, _ = client.create_authorization_url(endpoint, state=state, nonce=nonce, code_verifier=code_verifier)

header = jws.extract_compact(id_token.encode()).protected         # read, not trusted yet
if header.get("alg") not in ["RS256"]: raise IdTokenError(...)
if header.get("kid") and not any(k.kid == header["kid"] for k in keys.keys):
    keys = await self.keys(refresh=True)                           # the provider rotated
claims = jwt.decode(id_token, keys, algorithms=["RS256"]).claims
if claims.get("iss") != self.cfg.issuer: ...
if access_token and "at_hash" in claims and not hmac.compare_digest(claims["at_hash"], at_hash(access_token)): ...
```

`at_hash` binds the access token to the ID token: whoever swaps in another access token (to make userinfo return someone else) breaks it.

**Java** (`java/.../SecurityConfig.java`): Spring's defaults do the checks; the configuration that matters is what it is told about the provider.

```java
ClientRegistration.withRegistrationId("keycloak").clientId(clientId).clientSecret(secret)
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
        .scope("openid", "profile", "email")
        .issuerUri(issuer)            // the ID token's iss must equal this, character for character
        .jwkSetUri(oidc + "/certs").userInfoUri(oidc + "/userinfo")
        .providerConfigurationMetadata(Map.of("end_session_endpoint", oidc + "/logout"))
```

Building the registration in code (instead of `issuer-uri` in YAML) keeps start-up independent of the IdP: with `issuer-uri`, Spring Boot fetches the discovery document while starting, and an IdP outage stops your app from booting.

**Logout** has two halves. Ending the local session is not enough: Keycloak's SSO session would sign the user straight back in. RP-initiated logout ends both, and Keycloak then refuses the old refresh token (`invalid_grant`, "Session not active") and answers userinfo with 401.

What it does **not** do: the access token is a JWT, valid until `exp` (300 s in this realm). An API that checks it offline (lesson 04) keeps accepting it after logout. The integration test shows both: userinfo 401 right after logout, `exp - iat == 300` on the token in hand.

## Run it

```bash
make test
make -C .. keycloak && make run       # http://127.0.0.1:8403/login  (alice / dev-only-not-a-secret)
make run-java                         # http://127.0.0.1:8413/me
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_oidc_login_unit.py` | unit | full login against a fake provider over ASGI; each ID token defect refused on its own; rotated keys fetched once; `none`/HS256 refused; userinfo for another `sub` refused; logout sends `id_token_hint` |
| `tests/regression/test_oidc_login_regression.py` | regression | defect → refusal table, and the fields `/me` exposes (no tokens) |
| `tests/integration/test_oidc_login_keycloak.py` | integration | Python app signs alice in through Keycloak; logout ends the Keycloak session (login form shown again); JWT outlives logout; unregistered post-logout redirect refused; the Spring jar signs alice in too |
| `java/.../OidcLoginTest.java` | unit (Java) | Spring refuses wrong aud, iss, azp, nonce and userinfo `sub`, and does not compare `at_hash`; logout redirect carries `id_token_hint` |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Trusting `iss` from the token to pick the JWKS | attacker-hosted keys validate attacker tokens | issuer and JWKS come from configuration, never from the token |
| Discovery over a compromised network path | `jwks_uri` points elsewhere | HTTPS to the IdP, and check the document's `issuer` |
| `aud` not checked | an ID token issued to another app (yours or someone's) logs users in here | `aud` contains your client_id, `azp` is yours |
| Login state kept in a client-side cookie only | forged callback | server-side transaction (lesson 02) |
| Logout only clears the app's cookie | user "logs out" and is silently signed back in | RP-initiated logout; back-channel logout if other apps must follow |
| Clock skew between app and IdP | "issued in the future" for a few users | NTP; 30 to 60 s leeway, not minutes |

## Real-world notes

* Keep tokens server-side: the session store holds the ID token (needed for `id_token_hint`), the access and refresh tokens; the browser holds an opaque id. Lesson 08 builds that out.
* Back-channel logout (OIDC Back-Channel Logout 1.0) lets the IdP tell every app a session ended. Keycloak supports it per client; it needs the app to map the `sid` claim to its own sessions.
* `acr` in the ID token (`"1"` for this password login) is what step-up authentication keys on: an app can ask for `acr_values` and refuse a session whose `acr` is too low for a payment page.
* Authlib 1.9 warns that its own `authlib.jose` and its httpx integration are moving to `joserfc` and `httpx2`; this lesson already uses joserfc for the checks.
