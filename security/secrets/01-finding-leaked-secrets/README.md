# Finding leaked secrets: gitleaks in a pre-commit hook and in CI, over the whole git history

Author: Animesh Kumar Dubey

> gitleaks v8.30.1 (binary or `zricethezav/gitleaks:v8.30.1`), pre-commit 4.7, Python 3.13, Java 21. From this folder: `make test`; `make java` for the Java version; `make scan REPO=<path>` on any repository.

First lesson of [security/secrets](../). The secrets you stop committing here are loaded properly in [02-config-and-twelve-factor](../02-config-and-twelve-factor/) and made short-lived in [03-dynamic-db-credentials-openbao](../03-dynamic-db-credentials-openbao/).

![A commit passes the pre-commit hook; in CI gitleaks scans every commit and the HEAD tree; the triage groups findings by secret and marks each one LIVE or HISTORY; every one is rotated](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  C[git commit] -->|staged diff| H[pre-commit: gitleaks git --staged]
  R[(history: 4 commits)] --> G[gitleaks git] --> T[triage by SHA-256 of the secret]
  W[(HEAD tree)] --> D[gitleaks dir] --> T
  T --> L[LIVE: rotate, move to store, delete]
  T --> Y[HISTORY: rotate, history rewrite is optional]
```

## The problem

The tests build a throwaway repository at test time (the fake keys come from a seeded generator, so nothing key-shaped is ever committed to *this* repository) with four commits:

| # | Commit | What it contains |
|---|---|---|
| 1 | orders service skeleton | no secrets |
| 2 | configure AWS and the orders key | an AWS key id and secret, an `osk_live_...` orders key in `settings.py`, the same key in `scripts/smoke.sh` and `docs/api.md`, the documented all-zero placeholder |
| 3 | move credentials to the environment | `settings.py` and `smoke.sh` now read `os.environ` |
| 4 | CI release job | a GitHub token in `ci/release.env` |

A reviewer looking at HEAD sees one secret. `gitleaks dir` agrees: **1 finding**. `gitleaks git` reads every commit and finds **5 findings for 4 different secrets**; three of them were "removed" in commit 3 and are still in every clone, fork, CI cache and mirror. Deleting a file is not revoking a key.

The built-in rules are not enough either. Without our rule the orders key in `settings.py` is reported only because the variable name contains `KEY` (`generic-api-key`); the same key in a `curl -H "X-Orders: ..."` header is missed. One custom rule (`orders-service-key`) catches both and says which service the key belongs to, which is what the person on call needs at 3 a.m.

## When to use it and when not to

**Use the pre-commit hook** on every developer machine (`make hook`): it scans only the staged diff, takes milliseconds, and a secret that never reaches a commit needs no rotation.

**Use the history scan in CI** on every push, and once over the whole history of every repository you adopt. CI is the control you can enforce: hooks can be skipped with `git commit --no-verify`.

**Add a rule for every token format you issue.** Prefix your tokens (`osk_live_`, like `ghp_`, `xoxb-`, `sk_live_`) so a regex with a keyword pre-filter can find them without false positives; GitHub's push protection and secret scanning partner program work the same way.

**Do not** treat a scanner as the fix. It tells you that a secret leaked; the fix is rotating it, and the prevention is not having long-lived secrets in files at all ([03](../03-dynamic-db-credentials-openbao/)).

## Requirements

**Functional**

- `gitleaks git` with [.gitleaks.toml](.gitleaks.toml) reports the AWS key id, the AWS secret, the GitHub token and the orders key in both files: 5 findings.
- `gitleaks dir` on HEAD reports only the GitHub token; the triage marks it LIVE and the other three secrets HISTORY.
- `docs/` and the all-zero placeholder are allowlisted; the same real key in `docs/api.md` is not reported there, but is still found elsewhere.
- A baseline report makes old findings disappear and a new leak in a new commit fail the scan; a `.gitleaksignore` fingerprint accepts exactly one finding.
- The pre-commit hook rejects a commit with a staged orders key (HEAD does not move) and accepts the fixed file.
- The container image finds the same 5 findings as the binary and exits 1.

**Non-functional**

- No raw secret leaves the scanner: the Python and Java parsers keep only 16 hex digits of the secret's SHA-256, the raw report lives in a 0700 temporary folder that is deleted, and the hook runs with `--redact`.
- History and HEAD findings for the same file compare equal (paths made relative).

## How it works

The rule ([.gitleaks.toml](.gitleaks.toml)) extends the ~200 built-in rules:

```toml
[extend]
useDefault = true

[[rules]]
id = "orders-service-key"
regex = '''\b(osk_live_[a-z0-9]{32})\b'''
secretGroup = 1
entropy = 3.0            # "osk_live_aaaa..." in a unit test is not a key
keywords = ["osk_live_"] # cheap pre-filter: the regex only runs where the keyword appears
```

`keywords` matters at scale: gitleaks runs ~200 regexes over every line of every commit, and the keyword check (Aho-Corasick over all keywords at once) skips most of them. `entropy` (Shannon bits per character) filters obviously fake values.

The Python triage ([python/secrets_leak_scan](python/secrets_leak_scan)) needs an identity for each secret without keeping it:

```python
def secret_id(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()[:16]

def triage(history, head):
    live = {f.secret_sha256 for f in head}
    ...  # group history by secret_sha256, mark live ones
```

The Java version ([GitleaksReport.java](java/src/main/java/dev/animesh/secobs/secrets/leakscan/GitleaksReport.java), [Triage.java](java/src/main/java/dev/animesh/secobs/secrets/leakscan/Triage.java)) computes the same 16-digit handle, so a Python scanner and a Java gate agree on which secret is which:

```java
out.add(new Finding(i.get("RuleID").asString(), file, i.get("StartLine").asInt(),
        i.path("Commit").asString(""), i.get("Fingerprint").asString(), secretId(i.get("Secret").asString())));
```

`Finding.toString()` prints rule, file, line and commit, never the hash: a log line does not need it.

The hook ([.pre-commit-config.yaml](.pre-commit-config.yaml)) is a `local` hook with `language: system`, so it uses the gitleaks on `PATH` and needs no network:

```yaml
entry: gitleaks git --pre-commit --staged --redact --no-banner --verbose
```

Two ways to accept a finding, both proven by tests: a **baseline** (`--baseline-path old-report.json`, everything in it is ignored, used when adopting gitleaks on an old repository) and **`.gitleaksignore`** (one fingerprint `commit:file:rule:line` per line, for a reviewed and rotated key).

## Run it

```bash
make hook                       # install the pre-commit hook in your clone
make scan REPO=~/src/orders     # history + HEAD scan and the triage
make unit regression integration
make java
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_leak_scan_unit.py](tests/unit/test_leak_scan_unit.py) | report parsing keeps no secret; command flags; `scan()` deletes the raw report and fails loudly on gitleaks errors; triage LIVE/HISTORY; `.gitleaksignore` gate; CLI exit codes; the custom rule matches our format and not a short token; allowlist regexes; the hook scans `--staged` with `--redact` |
| unit | [tests/unit/test_leak_scan_gitleaks.py](tests/unit/test_leak_scan_gitleaks.py) | the real gitleaks: 5 history findings vs 1 in HEAD; the default rules miss the curl header; baseline reports only the new leak; `.gitleaksignore`; `--redact` output holds no secret; `pre-commit` blocks the commit and HEAD does not move |
| regression | [tests/regression/test_leak_scan_findings.py](tests/regression/test_leak_scan_findings.py) | rule, file, line and commit number of every finding (ours, default-only, HEAD) and the triage, vs [golden/findings.json](tests/regression/golden/findings.json) |
| integration | [tests/integration/test_leak_scan_container.py](tests/integration/test_leak_scan_container.py) | the pinned image with `--network none` finds the same 5 findings and exits 1 |
| java | [LeakScanTest.java](java/src/test/java/dev/animesh/secobs/secrets/leakscan/LeakScanTest.java) | parsing and hashing, relative paths, triage, ignore file, CLI exit codes (keys generated with `SecureRandom`) |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| A key "removed" in a later commit | 3 of 4 secrets are only in history; `gitleaks dir` misses them | scan history in CI; rotate every finding |
| Your own token format is not detected | default rules miss the curl header | a custom rule with a keyword, an entropy floor and a prefix you control |
| Docs and test fixtures drown the report | `docs/api.md` would add a finding per example | path and regex allowlists, a documented placeholder value |
| Old findings block adoption | 5 findings fail every build | `--baseline-path`, then burn the baseline down |
| `git commit --no-verify` | the hook is skipped | the same scan in CI is the enforced control |
| The scanner leaks the secret | default report has `Secret` and `Match` in clear | `--redact` for anything printed; hash for identity |

## Real-world notes

- Rotation order matters: issue the new credential, deploy it, then revoke the old one; revoking first is an outage. Track the time from leak to revocation, not from leak to detection.
- History rewrites (`git filter-repo`) are for repository hygiene and size, not security: forks, clones, pull-request refs and CI caches keep the old objects. GitHub keeps `refs/pull/*` even after a force-push.
- Push protection on the hosting platform (GitHub, GitLab) blocks known provider formats server-side and cannot be skipped like a local hook; use it alongside gitleaks for your own formats.
- At scale teams scan every repository nightly with a baseline per repo and alert only on new fingerprints, and they report findings to the key's owner automatically. Generic rules produce most false positives; custom prefixed formats produce almost none.
