# Scopes, roles and a Rego policy: three layers of authorization on one API

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI, PyJWT, httpx), Java 21 (Spring Boot 4.2.1 resource server, method security), Open Policy Agent 1.23.3 (`openpolicyagent/opa:1.23.3-static`, Rego v1), Keycloak 26.8.3. `make test` from this folder; `make opa-test` for the Rego tests alone.

Builds on [04](../04-resource-server/) (the token checks). Related: [BOLA / IDOR](../../api-security/01-bola-idor/), the vulnerability per-object rules prevent; in engineering-tutorials, [the API gateway](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/api-gateway), where coarse checks usually live.

![Users from Keycloak call the orders API with bearer tokens; the API checks the token and scope first, then asks OPA's orders.authz policy with subject, action and order; if OPA is down the answer is deny](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml).*

```mermaid
flowchart LR
  T[token: sub, scope,<br/>realm_access.roles, region] --> V{valid token?}
  V -- no --> A401[401]
  V -- yes --> S{scope for this action?<br/>what the APP may do}
  S -- no --> A403s[403 insufficient_scope<br/>policy not asked]
  S -- yes --> P[OPA data.orders.authz.decision<br/>input: subject, action, order]
  P -- allow --> OK[200]
  P -- deny + reasons --> A403[403 with reasons]
  P -- timeout / no result --> A503[503 deny, fail closed]
```

## The problem

Three different questions get mixed up in one `if`:

* **Scope**: what did the user allow *this application* to do? `orders.refund` is granted to the app, at consent, per client. A scope never makes a user more powerful.
* **Role**: who is the *user*? `support`, `supervisor`. A role never lets an app do more than its scopes.
* **This user on this object**: may bob refund *order 2*? It belongs to alice, is in bob's region, and is 250 (over bob's limit). Neither scopes nor roles can express that; code that tries ends up with `if role == "support" and order.region == user.region and order.amount <= 100 and order.owner != user.sub` copied into every endpoint, and the copy that forgets the last clause is the incident.

What the policy decides, from [golden/decisions.json](tests/regression/golden/decisions.json) (32 cases; all users' tokens carry both scopes):

| Request | Decision | Reasons |
|---|---|---|
| alice reads order 1 (hers) | allow | owner reads own order |
| alice reads order 3 (erin's, us) | deny | no rule grants this |
| alice refunds order 1 (hers) | deny | no rule grants this; nobody refunds their own order |
| bob (support, eu) refunds order 1 (eu, 40) | allow | support refunds up to 100 in their region |
| bob refunds order 2 (eu, 250) | deny | no rule grants this |
| bob refunds order 4 (his own, 20) | deny | **nobody refunds their own order**; support refunds up to 100 in their region |
| carol (support, us) reads order 1 (eu) | deny | no rule grants this |
| dave (supervisor) refunds order 2 (250) | allow | supervisor refunds any amount |

The bob/order 4 row is the point of `deny` rules: a grant matched, the separation-of-duties rule matched too, and deny wins with both reasons listed.

## When to use it and when not to

**Use a policy engine** when rules depend on attributes of the user *and* the resource, change more often than the code, or must be the same across services written in different languages (here Python and Java call the same Rego).

**Stay with scopes and roles in code** for coarse gates ("only staff may list all orders": the Java `/orders` endpoint is `hasAnyRole('support', 'supervisor')`, no policy call), and when one service owns one simple rule.

**Not a replacement** for the token checks (lesson 04) or the scope check: the scope check runs first and a request without the scope never reaches the policy (the Java test asserts zero policy calls).

## Requirements

**Functional**

* Subject from the token: `preferred_username`, `realm_access.roles`, `region` (Keycloak's group mapper emits a list; the first element is used), `scope` split into a list.
* Scope per action: `read` needs `orders.read`, `refund` needs `orders.refund` (403 `insufficient_scope` before the policy).
* OPA decides with `{"subject", "action", "resource": {owner, region, amount}}` and answers `{"allow", "reasons"}`; the API returns the reasons in its 403.
* Fail closed: OPA unreachable, no answer within 2 s, a 500, a non-JSON answer, or no `result` (policy not loaded) means deny (503 in Python, 403 in Java).
* Rules: owners read their orders; support reads and refunds (≤ 100) in their region; supervisors read and refund anything; nobody refunds their own order; the scope must match the action even in the policy (defence in depth).

**Non-functional**

* `opa test` (8 Rego tests), `opa fmt -l` (no output) and `opa check --strict` pass; the opa binary is pinned to 1.23.3 in CI.
* Python 100% line coverage, Java 100%.

## How it works

**The policy** (`policy/orders.rego`): grants and denies are sets of reasons; `allow` is "some grant and no deny".

```rego
grant contains "support refunds up to 100 in their region" if {
	input.action == "refund"
	"orders.refund" in subject.scopes
	"support" in subject.roles
	same_region
	resource.amount <= 100
}

deny contains "nobody refunds their own order" if {
	input.action == "refund"
	resource.owner == subject.sub
}

allow if {
	count(grant) > 0
	count(deny) == 0
}
```

**Python** (`python/oauth_authz/api.py`, `opa.py`):

```python
if scope not in subject.scopes:                 # coarse: did the user let this app do this?
    return 403 insufficient_scope
decision = await opa.decide(subject.as_input(), action, resource)
...
except (httpx.HTTPError, ValueError) as e:      # in OpaClient.decide
    return Decision(False, [f"policy engine unavailable: {type(e).__name__}"], "fail-closed")
```

**Java** (`java/.../SecurityConfig.java`, `OrdersController.java`, `OpaAuthorizer.java`): scopes become `SCOPE_*`, Keycloak realm roles become `ROLE_*`, and the policy is a bean method in the SpEL expression:

```java
@PostMapping("/orders/{id}/refund")
@PreAuthorize("hasAuthority('SCOPE_orders.refund') and @opa.allowed(authentication, 'refund', #id)")
```

SpEL short-circuits `and`, so OPA is only called when the scope is there.

## Run it

```bash
make test                     # unit tests run the real opa binary if it is on PATH (CI installs 1.23.3)
make opa-test                 # PASS: 8/8
make -C .. keycloak && make opa && make run
TOKEN=...                     # bob's token from orders-spa with scope "openid orders.read orders.refund"
curl -s -XPOST localhost:8407/orders/2/refund -H "Authorization: Bearer $TOKEN"
# {"error":"forbidden","reasons":["no rule grants this"],"source":"opa"}
```

## What the tests prove

| Test | Level | Proves |
|---|---|---|
| `tests/unit/test_authz_unit.py` | unit | `opa test` 8/8, `opa fmt`, `opa check --strict`; 12 decisions with `opa eval`; the API sends the right input; a slow JWKS endpoint holds up no other request, an error page there is a 401; no scope, no policy call; deny is 403 with reasons; four ways OPA can fail are all deny; the API against a real `opa run --server` |
| `tests/regression/test_authz_regression.py` | regression | all 32 user × action × order decisions and reasons |
| `tests/integration/test_authz_keycloak_opa.py` | integration | Keycloak tokens carry roles, region and scopes; OPA in Docker; 10 requests through the Python **and** the Java API give the expected status, including a supervisor whose app lacks `orders.refund` (403) |
| `java/.../AuthzTest.java` | unit (Java) | authority mapping; `@PreAuthorize` sends the right input; a signed token without `exp` or another required claim is refused; no scope, no policy call; role-only rule; OPA down or hanging is deny |

## Failure modes

| What breaks | How it shows | Fix |
|---|---|---|
| Fail open on policy errors | an OPA outage silently allows everything | deny on any error or missing result (tested four ways) |
| Policy and code drift | Rego says 100, a code path says 500 | one decision point; the golden matrix catches changes in review |
| Roles in the token are stale | a removed supervisor keeps refunding until the token expires (300 s) | short tokens; for sensitive actions, fetch roles from the source at decision time |
| Missing attributes (no `region`) | `same_region` is undefined, rule does not match: deny | deny by default makes missing data safe; alert on it |
| Latency of a policy call per request | +1 network hop | run OPA as a sidecar on localhost, or embed it (OPA as a Go library, or compile Rego to Wasm) |

## Real-world notes

* Teams usually run OPA next to each service (sidecar or daemon) with policies pulled as signed bundles, so a decision is a localhost call and policy rollout is a separate pipeline with its own tests (`opa test` is just another unit test job).
* Decision logs (OPA can ship every input and result) are the audit trail for "why was this allowed": keep them, they answer the questions auditors ask.
* For relationship-based rules ("editors of the folder that contains this doc"), look at Zanzibar-style systems (OpenFGA, SpiceDB); Rego fits attribute rules like the ones here.
