# OAuth 2.1 grants: which one fits which client, proven against a Keycloak realm

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, httpx 0.29), Java 21 (Spring Boot 4.2.1), Keycloak 26.8.3 (`start-dev --import-realm`, realm in [`../_realm`](../_realm/oauth2-oidc-realm.json)). Run everything with `make test` from this folder; `make java` for the Spring version.

First lesson of [OAuth2 and OIDC](../). The next ones take each grant apart: [02 authorization code + PKCE](../02-authorization-code-pkce/), [05 client credentials](../05-client-credentials/), [06 refresh tokens](../06-refresh-rotation-and-token-exchange/). Token formats are in the [JWT section](../../jwt/). Related in engineering-tutorials: [the API gateway pattern](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/api-gateway), where these tokens are usually checked first.

![Clients on the left, Keycloak's endpoints in the middle, outcomes on the right: code with PKCE gives user tokens, client credentials a service token, the device flow tokens after pending and slow_down, implicit and password are refused](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py`. The same flows as Mermaid:*

```mermaid
flowchart LR
  Q1{A user takes part?} -- no --> CC[client credentials<br/>confidential client only]
  Q1 -- yes --> Q2{Browser on this device?}
  Q2 -- no --> DC[device authorization grant<br/>RFC 8628]
  Q2 -- yes --> AC[authorization code + PKCE<br/>public or confidential]
  L[implicit / password] -.->|"removed in OAuth 2.1"| AC
```

## The problem

OAuth 2.0 (RFC 6749, 2012) shipped four grants. Two of them are now known to be unsafe, and OAuth 2.1 removes them:

* **Implicit** (`response_type=token`) puts the access token in the URL fragment. The test below shows Keycloak doing exactly that for a client configured the 2015 way: `http://127.0.0.1/callback#...&access_token=eyJ...`. From there it reaches browser history, any script on the page, and the logs of error reporters and analytics that record the address (not the `Referer` header: browsers strip the fragment there, RFC 9110 section 10.1.3). Nothing binds it to the client that asked.
* **Password** (resource owner password credentials) hands the user's password to the app. The test logs alice in that way with one POST: no login page, so no MFA, no SSO, no consent, and the app has now seen a password it must never store.

Teams still pick them because the code is shorter. A second common mistake is to use client credentials for "the backend of a user-facing app": every token then carries the app's identity, not the user's, and the API can no longer tell alice from bob.

## When to use it and when not to

| Client | Grant | Client type | Why |
|---|---|---|---|
| server-rendered web app | authorization code + PKCE | confidential | user signs in at the IdP; the server can keep a secret |
| single-page app, no backend | authorization code + PKCE | public | PKCE is its only binding (better: a BFF, lesson 08) |
| mobile app | authorization code + PKCE | public | system browser, loopback or claimed-HTTPS redirect |
| nightly billing job | client credentials | confidential | no user: the job acts as itself |
| smart TV app, CLI on a build server | device code | public | the user approves on a phone |
| script with no credential store | none | - | use workload identity (a platform-issued key or token) |
| anything asking for implicit or password | refused | - | use authorization code + PKCE |

This table is `oauth_flows.decision.EXAMPLES` run through `advise()`, stored in [`tests/regression/golden/decisions.json`](tests/regression/golden/decisions.json).

**Not covered here:** CIBA (backchannel authentication, for a call-centre agent approving on the user's phone), the JWT bearer grant (RFC 7523) and SAML bearer: they exist, they are niche, and a decision table that includes them stops being a table.

## Requirements

**Functional**

* `advise(profile)` returns the grant, the client type and the reason; implicit and password are refused with the replacement.
* Request builders for every grant (`grants.py`) produce exactly what goes on the wire.
* A device-flow poller that follows RFC 8628 section 3.5: wait `interval` first, keep going on `authorization_pending`, add 5 s to **every later** poll on `slow_down`, stop on `access_denied`, `expired_token`, or before `expires_in` runs out.
* HTTP API: `GET /flows`, `GET /examples`, `POST /advise`, `GET /healthz` (Python on 8401; Java the same).

**Non-functional (what the tests check)**

* The Keycloak realm is configured the OAuth 2.1 way and the integration tests prove each grant works or is refused there.
* The poller is deterministic: HTTP, sleep and clock are injected (a 45 s transcript runs in microseconds).
* 100% line coverage in Python and Java.

## How it works

**The decision** (`python/oauth_flows/decision.py`, `java/.../FlowAdvisor.java`). Three questions, in this order, and the removed grants are checked before anything else so they cannot slip through a later branch:

```python
if p.requested == IMPLICIT:  return Advice(REFUSED, "-", "...token in the URL fragment...", instead=AUTH_CODE_PKCE)
if p.requested == PASSWORD:  return Advice(REFUSED, "-", "...skips MFA, SSO and consent...", instead=AUTH_CODE_PKCE)
if not p.user_present:       return CLIENT_CREDENTIALS if p.can_keep_secret else REFUSED (workload identity)
if not p.has_browser:        return DEVICE_CODE
return AUTH_CODE_PKCE (confidential if it can keep a secret, else public)
```

```java
if (!p.userPresent()) {
    if (!p.canKeepSecret()) return new Advice(REFUSED, "-", "...cannot keep a credential", "workload identity ...");
    return new Advice(CLIENT_CREDENTIALS, "confidential", "no user: the client acts on its own behalf", null);
}
```

**The device poller** (`device.py`, `DevicePoller.java`). The rule people get wrong is that `slow_down` is permanent: the interval grows by 5 s for the rest of the flow, not for one poll.

```python
sleep(interval)
status, body = post(device_token(client_id, device_code))
if error == "slow_down":
    interval += 5          # every later poll waits longer
```

Transcript from the golden file: pending, pending, slow_down, pending, tokens, with waits 5, 5, 5, 10, 10 (35 s in all).

**The realm** (`../_realm/oauth2-oidc-realm.json`): `flows-web` (public, `pkce.code.challenge.method: S256`, implicit and direct grants off), `flows-legacy` (the same app with `implicitFlowEnabled` and `directAccessGrantsEnabled` on), `flows-service` (confidential, service account only), `flows-tv` (public, `oauth2.device.authorization.grant.enabled`).

What Keycloak 26.8.3 answers, as the integration test records it:

| Attempt | Answer |
|---|---|
| code + S256 challenge, `flows-web` | 302 with `code`, `state` and `iss` (RFC 9207), tokens on redeem |
| code without a challenge, `flows-web` | `invalid_request`: "Missing parameter: code_challenge_method" |
| `response_type=token`, `flows-web` | `#error=unauthorized_client` "Implicit flow is disabled for the client" |
| `response_type=token`, `flows-legacy` | `#access_token=eyJ...` in the fragment |
| password grant, `flows-web` | 400 `unauthorized_client` "Client not allowed for direct access grants" |
| password grant, `flows-legacy` | 200: tokens for alice |
| client credentials, `flows-service` | 200, no refresh token |
| client credentials, public `flows-web` | 401 `unauthorized_client` "Public client not allowed to retrieve service account" |
| device code: second poll without waiting | `slow_down` |
| device code after "Grant Access to flows-tv" → Yes | tokens; the device code then answers `invalid_grant` |
| device code after → No | `access_denied` |
| `redirect_uri=http://127.0.0.1:49152/callback` (registered without port) | accepted: RFC 8252 7.3, loopback ports are free |

## Run it

```bash
make test                    # unit + regression + integration (starts Keycloak in Docker, ~35 s)
make unit regression         # offline, under 1 s
make java                    # mvn verify with the 90% coverage gate
make -C .. keycloak          # Keycloak on :8080 with the realm, then:
OAUTH2_OIDC_KEYCLOAK_URL=http://127.0.0.1:8080 make integration
make run                     # http://127.0.0.1:8401/flows
curl -s -XPOST localhost:8401/advise -H 'content-type: application/json' \
  -d '{"user_present":true,"can_keep_secret":false,"has_browser":false}'
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_flows_unit.py` | unit | every branch of the decision; request bodies; `slow_down` adds 5 s for every later poll (waits 5, 5, 10, 10, 15); denied and expired end the flow; the API |
| `tests/regression/test_flows_regression.py` | regression | the decision table and a polling transcript match the golden files |
| `tests/integration/test_flows_keycloak.py` | integration | each row of the Keycloak table above, including a full device flow with consent |
| `java/.../FlowAdvisorTest.java` | unit (Java) | the same decisions and poller rules; `HttpTokenEndpoint` keeps 4xx bodies; the API |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| A client keeps implicit "for the old SPA" | tokens in URL fragments, in history and in reach of every script on the page | switch the SPA to code + PKCE; turn implicit off per client (test: `flows-legacy`) |
| Password grant "for our own mobile app" | MFA never asked; phishing-friendly login form inside the app | code + PKCE in the system browser |
| Device poller ignores `slow_down` | the IdP answers `slow_down` forever, then rate limits the client | add 5 s permanently, as `poll_for_token` does |
| Poller polls until a fixed count | the user approves at second 590 of 600, the CLI gave up at 300 | poll until `expires_in`, stop before it |
| Client credentials used for user requests | the API sees `service-account-...` for every user; audit logs lose the person | authorization code for user requests; token exchange (lesson 06) between services |
| Public client with client credentials | 401 `unauthorized_client` | a public client cannot authenticate; give the backend its own confidential client |

## Real-world notes

* Big identity providers have already done this: Microsoft and Google discourage implicit for new apps, and Keycloak creates clients with implicit off. The risk is in old clients nobody revisits; a nightly check of every client's flags against a policy like this table catches them.
* Keycloak's device user codes are 8 characters (`XXXX-XXXX`, checked by the test): short enough to type on a phone, so the 600 s lifetime and the login rate limits are what stop guessing. Show the code on the TV with `verification_uri_complete` as a QR code so nobody types it at all.
* Loopback redirects with any port (RFC 8252) are why native apps can avoid custom URL schemes, which any other app can register too (lesson 02 shows that interception).
* OAuth 2.1 is still a draft (December 2026), but almost everything it requires is already in RFC 9700, the security best current practice of January 2025: exact redirect matching, no password grant, PKCE for public clients and refresh tokens bound or rotated for them are a MUST there. Two points are softer: PKCE for confidential clients is RECOMMENDED, and implicit is a SHOULD NOT.
