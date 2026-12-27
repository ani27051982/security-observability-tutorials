# Secrets: find leaks, load safely, make credentials short-lived, sync them into Kubernetes, encrypt with rotating keys

Author: Animesh Kumar Dubey

> gitleaks 8.30.1, OpenBao 2.7.4, Postgres 18.1, External Secrets Operator (chart 2.15.0) on kind, Tink 1.24, Python 3.13, Spring Boot 4.2. CI: [secrets.yml](../../.github/workflows/secrets.yml). Extra Python package for this section: [requirements.txt](requirements.txt) (psycopg).

| Lesson | What it proves |
|---|---|
| [01-finding-leaked-secrets](01-finding-leaked-secrets/) | a key "removed" in a later commit is still in history: `gitleaks git` finds 5 findings for 4 secrets where `gitleaks dir` finds 1; a custom rule catches the in-house token format the default rules miss; baseline, `.gitleaksignore` and a pre-commit hook that blocks the commit |
| [02-config-and-twelve-factor](02-config-and-twelve-factor/) | env secrets leak to children, `/proc` and `docker inspect`, file secrets do not; the app refuses to start with exit 78 and names what is missing; pydantic and Spring Boot print rejected secret values unless stopped; logs and `/actuator/env` are redacted |
| [03-dynamic-db-credentials-openbao](03-dynamic-db-credentials-openbao/) | OpenBao creates a Postgres user per instance; it expires in seconds without renewal, renewals stop at max_ttl, the keeper switches users with no failed request and gets a new user after an outage that outlived the lease, revocation kills open sessions, the admin password is rotated away |
| [04-kubernetes-external-secrets](04-kubernetes-external-secrets/) | ESO syncs OpenBao into an owned Secret with Kubernetes auth bound to one service account and audience; rotation reaches mounted files but not env vars; manifests validated with kubeconform and cross-reference rules (kind test in CI) |
| [05-envelope-encryption](05-envelope-encryption/) | a DEK per record wrapped by a rotating KEK (local ring, Tink keyset, OpenBao transit); re-wrap rewrites 0.027% of the bytes and leaves every ciphertext byte-identical; retiring the old KEK shreds old backups |

Shared test infrastructure for the integration tests (OpenBao, Postgres, a Docker network) is in [_lib/secrets_testlib.py](_lib/secrets_testlib.py).
