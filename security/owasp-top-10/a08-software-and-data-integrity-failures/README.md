# A08 Software and Data Integrity Failures: pickle and ObjectInputStream RCE, forged webhooks, swapped updates and a poisoned pipeline

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, `hmac`, `cryptography` 51 for Ed25519) and Java 21 (Spring Boot 4.2.1,
> Jackson 3, JDK `Signature("Ed25519")`, JEP 290 filters). Four integrity failures, each shown
> working on `vulnerable/` and refused by `fixed/`, plus a GitHub Actions auditor for the CI part.
> Run `make test` from this folder (Python), `make java` for JUnit, `make audit-ci` for the auditor.

Part of [OWASP Top 10:2025](../README.md). Previous: [A07 Authentication Failures](../a07-authentication-failures/).
Next: [A09 Security Logging and Alerting Failures](../a09-security-logging-and-alerting-failures/).
Related in engineering-tutorials: [idempotency-keys](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/idempotency-keys)
(the event-id deduplication a webhook receiver needs), [exactly-once](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/messaging/exactly-once)
(why "at least once" delivery means duplicates are normal).

![Untrusted input on the left (a serialized cookie, a webhook, a download mirror, a fork's pull request) passes through verification in the fixed service (HMAC tag, webhook signature, Ed25519 manifest signature, ci_audit) before it can change preferences, orders, installed plugins or releases](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py`.*

```mermaid
flowchart LR
  C[prefs cookie] -->|vulnerable| P[pickle.loads / readObject: code runs]
  C -->|fixed| H{"HMAC tag valid?"} -->|yes| J["json.loads: dict only"]
  W[webhook] -->|vulnerable| O[order paid]
  W -->|fixed| S{"HMAC of t.body valid, t within 300 s, id unseen?"} -->|yes| O
  U[mirror: plugin + sha256] -->|vulnerable| I[installed]
  U -->|fixed| E{"Ed25519 with pinned key, sha256 matches, version newer?"} -->|yes| I
```

## The problem

Integrity failures are about trusting bytes because of the channel they arrived on: our own
cookie, our payment provider's URL, our download server, our CI. Every one of those channels
can be written by someone else. Measured on this lesson's services:

| Attack | Vulnerable | Fixed |
|---|---|---|
| Cookie = pickle whose `__reduce__` is `eval(...)` | **code runs in the uvicorn process** (it writes the server's PID to a file), response 200 | 400 `preferences rejected: malformed`, nothing parsed |
| Cookie = Java stream with a `ReportExportJob` | `readObject` writes the file, *then* the cast fails: 500, damage done | 400; with `ObjectInputStream` kept, a JEP 290 allowlist rejects the class before `readObject` |
| `POST /webhooks/payment {"order_id":1,"status":"paid"}` from anyone | **order 1 paid** (49.99, no money) | 401; a valid provider signature replayed: `"duplicate": true`, no change |
| Mirror serves `evil` plugin with its own sha256 | installed | `manifest signature invalid` |
| Mirror serves last year's signed plugin (rollback) | installed | `version 1 is not newer than 1` |
| `ci/vulnerable-release.yml` | `pull_request_target` + PR checkout, `${{ github.event.pull_request.title }}` in `run:`, `curl \| bash`, tags, no `permissions`, release without provenance | `ci/fixed-release.yml`: 0 findings |

Outcomes are recorded in [tests/regression/golden/attack_outcomes.json](tests/regression/golden/attack_outcomes.json)
and the auditor's findings in [golden/ci_audit_findings.json](tests/regression/golden/ci_audit_findings.json).

## When to use it and when not to

**Use** signed tokens (HMAC with a server key) for any state you hand to a client and read back,
signed webhooks for every inbound integration, signatures with a pinned key for anything you
download and execute, and least-privilege, SHA-pinned workflows for any pipeline that holds secrets.

**Not needed**: encryption on top of an HMAC cookie unless the content is secret (a tag proves
integrity, not confidentiality); an HMAC for data that never leaves the server. **Never** "fix"
`pickle` or `ObjectInputStream` with a blocklist of dangerous classes: new gadgets appear in every
library release. Use a data-only format (JSON); if Java serialization must stay for a while, an
allowlist filter is the bridge, not the destination.

## Requirements

Functional (tested in Python and Java):

- Preferences cookies are `base64url(json).base64url(HMAC-SHA256(key, json))`; anything else,
  a wrong tag, more than 4 KB or a JSON value that is not an object is a 400. Preferences that would not fit
  are refused with 422 when they are saved. The key is random per process (32 bytes).
- Webhooks are accepted only with `X-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>." + raw body)>`,
  `|now - t| <= 300 s`, compared in constant time; the same event id is applied once, also when it is delivered twice at the
  same moment; ids are remembered for 31 days, longer than the provider can send an event again.
- Updates install only when the Ed25519 signature over the canonical manifest verifies with the
  pinned key, the artifact's SHA-256 equals the signed one, the version is newer, and the name is
  `[a-z][a-z0-9-]{0,40}`; nothing is written otherwise.
- `ci_audit.py` reports CI001-CI006 (below) and exits 1 on any error.

Non-functional: secrets and keys are generated at test time; the fixed Java service refuses to
start without `A08_WEBHOOK_SECRET`; the vulnerable apps bind to 127.0.0.1 and only tests run them.

## How it works

### 1. Deserialization: data formats cannot call code

```python
# vulnerable: the cookie decides which callable runs
return pickle.loads(base64.b64decode(prefs))

# the exploit, built by the test (no class of ours needs to exist on the server)
class Exploit:
    def __reduce__(self):
        return eval, ("__import__('pathlib').Path(...).write_text('pwned') and {'theme': 'dark'}",)
```

The server answers `{"theme": "dark"}` and looks healthy. The fix verifies a tag before parsing,
and parses JSON, which has no way to name a function:

```python
payload_b64, tag_b64 = cookie.split(".")
payload = unb64(payload_b64)
if not hmac.compare_digest(unb64(tag_b64), hmac.new(key, payload, hashlib.sha256).digest()):
    raise ValueError("bad signature")  # checked before a single byte is parsed
prefs = json.loads(payload)
```

Java has the same shape with a twist the test makes visible: `ReportExportJob` is an ordinary
application class whose `readObject` writes a file ("resume an interrupted export"). Real attacks
use library gadget chains; this lesson needs none, because the application's own class is the
gadget. `(Preferences) in.readObject()` throws `ClassCastException`, after the file is written.
`SafeObjectInput` shows the JEP 290 bridge:

```java
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(allowlist + ";maxdepth=5;maxrefs=100;maxbytes=4096;!*");
in.setObjectInputFilter(filter);   // rejected at the class descriptor: InvalidClassException ... REJECTED
```

### 2. Webhooks: sign the bytes, bound the time, remember the id

```python
body = await request.body()                      # the exact bytes that were signed, before any parsing
verify(x_signature, body)                        # HMAC(secret, f"{t}." + body), |now - t| <= 300, compare_digest
event = json.loads(body)
if event["id"] in seen_events: return {"received": event["id"], "duplicate": True}
```

Three details the tests pin down: re-serialising the JSON (`json.dumps(json.loads(body), indent=2)`)
breaks the signature, so the check must run on raw bytes (Java: `@RequestBody byte[] body`);
a replay of a captured, valid request inside the window is accepted as a no-op; and the ids must be
kept much longer than the window. It is tempting to forget an id after 600 s, because a captured
request is too old by then. But a provider signs **every delivery attempt with a new timestamp**
([Stripe](https://docs.stripe.com/webhooks) retries for up to three days and lets you resend by hand
for up to 30), so a late retry passes the timestamp check, and a shop that had forgotten the id would
set a refunded order back to paid. Only requests with a valid signature are remembered, so an
attacker cannot fill the list. In production it is a table with a unique key on the event id,
written in the same transaction as the order.

### 3. Updates: a checksum is not a signature

```python
trusted_key.verify(bytes.fromhex(manifest["signature"]), canonical(manifest))   # who made it
if hashlib.sha256(artifact).hexdigest() != manifest["sha256"]: ...              # these bytes
if manifest["version"] <= installed_version: ...                                # not a rollback
```

The private key lives with the release process (KMS or HSM), never on the mirror; the public key
ships inside the updater. The vulnerable updater's SHA-256 came from the same server as the
artifact, so whoever controls one controls both.

### 4. The pipeline: `ci_audit.py`

| Rule | Finds | Real incident pattern |
|---|---|---|
| CI001 | `pull_request_target` with `actions/checkout` of `pull_request.head` | "pwn request": fork code with the base repo's secrets |
| CI002 | `${{ github.event.pull_request.title }}`, `head_ref`, comment bodies... inside `run:` | script injection via a PR title or branch name |
| CI003 | `curl ... \| sh` | the Codecov bash uploader compromise (2021) |
| CI004 | `uses: owner/action@tag` | tj-actions/changed-files tags moved to a malicious commit (March 2025) |
| CI005 | no top-level `permissions:` or `write-all` | every job gets the default token, which may write everything in repositories and organizations created before [February 2023](https://github.blog/changelog/2023-02-02-github-actions-updating-the-default-github_token-permissions-to-read-only/) |
| CI006 | a job publishing a release without `attest-build-provenance` | nobody can verify which commit built the artifact |

`ci/fixed-release.yml` passes untrusted text through `env:` (the shell sees a variable, not code),
pins actions to commit SHAs with the tag as a comment, sets `permissions: contents: read` and
widens it only in the publishing job, and attests build provenance before uploading.

## Run it

```bash
make test            # Python unit, regression and integration
make unit            # exploit tests in-process (~1 s)
make integration     # both services under uvicorn: RCE proven by the server's PID, signed webhook over HTTP
make java            # JUnit: gadget over real HTTP (500 + file written), JEP 290, webhooks, Ed25519 updates
make audit-ci        # the auditor on both example workflows
make run-fixed       # http://127.0.0.1:8608 with A08_WEBHOOK_SECRET=dev-only-not-a-secret
```

## What the tests prove

| Test file | Level | Proves |
|---|---|---|
| `tests/unit/test_a08_integrity_unit.py` | unit | pickle RCE on vulnerable, refused on fixed; signed cookie round trip, forgery, size, shape; forged, wrong-key, swapped-body, reformatted, replayed and stale webhooks; a provider's retry 1, 3 and 30 days later is a duplicate; malformed headers and bodies are 401 and 422, not a crash; checksum-only updater installs evil and rollbacks, signed updater rejects 7 attacks and writes nothing; auditor finds CI001-CI006 and passes the fixed workflow |
| `tests/regression/test_a08_findings_regression.py` | regression | auditor findings and the attack outcome table match golden/ |
| `tests/integration/test_a08_over_http_integration.py` | integration | the pickle cookie runs code in the uvicorn process (PID differs from the test's); unsigned webhook 200 vs 401; signed webhook over HTTP with the secret from the environment |
| `vulnerable/java/.../IntegrityExploitTest.java` | JUnit | `ReportExportJob` writes its file over real HTTP although the response is 500; forged webhook; swapped and rolled-back plugin install |
| `fixed/java/.../IntegrityDefenceTest.java` | JUnit | signed JSON cookies, JEP 290 rejects the gadget before `readObject`, webhook checks (one event delivered four times at once is applied once), Ed25519 updater, startup fails without a secret |

## Failure modes

| What breaks in production | How it shows up | Fix |
|---|---|---|
| Signature checked on re-serialised JSON | valid provider webhooks fail, or a framework normalises the attacker's body into a valid one | verify the raw request bytes, then parse |
| `==` on tags | timing side channel on the tag | `hmac.compare_digest`, `MessageDigest.isEqual` |
| Event ids forgotten when the timestamp window closes | a retry hours later has a new timestamp and is applied again | keep ids longer than the provider retries or resends |
| No timestamp in the signed string | a captured webhook works forever | sign `t.body`, enforce a window, dedupe ids |
| Cookie key derived from something guessable or shared between environments | staging cookies work in production | 32 random bytes per environment from a secret store; rotate with a key id |
| Blocklist filter for `ObjectInputStream` | next library upgrade brings a new gadget | allowlist (`...;!*`), then remove Java serialization |
| Updater pins the key but not the version | signed but vulnerable old release installed | monotonic version or TUF-style metadata with expiry |
| Actions pinned to tags | a moved tag runs new code with your secrets | pin to SHAs, let Dependabot propose updates |

## Real-world notes

- Python's own documentation warns that `pickle` must never load untrusted data; the same applies to
  `yaml.load` without `SafeLoader`, `shelve`, and `joblib`/`torch.load` of model files from the
  internet (model-hub malware is pickles).
- Java's `ObjectInputStream` RCEs (Apache Commons Collections 2015, then WebLogic, Jenkins, JBoss)
  are why JEP 290 exists; JDK 17 added context-specific filter factories (JEP 415) for a JVM-wide policy.
- Payment providers sign webhooks exactly like this lesson (Stripe's `t=...,v1=...`, GitHub's
  `X-Hub-Signature-256`); their SDKs' verify helpers take the raw body for the same reason.
- Sigstore (cosign, keyless signing with OIDC identities) and SLSA provenance (`actions/attest-build-provenance`)
  are the managed versions of the updater's pinned key and of CI006.
- This repository's own workflows pin actions by major version for readability, and CI004 would flag
  them. That is a deliberate trade-off for a tutorial repo without release secrets; a pipeline that
  publishes artifacts or holds deploy credentials should pin SHAs.
