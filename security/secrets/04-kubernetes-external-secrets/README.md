# Kubernetes External Secrets: OpenBao into a Kubernetes Secret, with Kubernetes auth and live rotation

Author: Animesh Kumar Dubey

> External Secrets Operator (Helm chart 2.15.0), OpenBao 2.7.4 in dev mode, kind v0.33.0 (CI), kubeconform with the datreeio CRDs catalog, Python 3.13, Spring Boot 4.2. From this folder: `make test` (the kind test runs in CI); `make lint`; `make cluster eso deploy rotate` on a machine that runs kind.

Fourth lesson of [security/secrets](../). The app side is [02-config-and-twelve-factor](../02-config-and-twelve-factor/) (secrets as files); the auth method is the one [03-dynamic-db-credentials-openbao](../03-dynamic-db-credentials-openbao/) recommends for pods; [05-envelope-encryption](../05-envelope-encryption/) covers what to do with keys rather than passwords.

![OpenBao holds secret/orders and a Kubernetes auth role; the SecretStore logs in with a token for one service account; the ExternalSecret reads secret/orders every 10 seconds and writes the Secret orders-db; the kubelet updates the mounted files, while the environment variable stays frozen](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  subgraph OpenBao
    R["auth/kubernetes role orders<br/>SA orders-secrets-reader, audience openbao"]
    K["secret/orders (KV v2)"]
  end
  S["SecretStore openbao"] -->|"TokenRequest + login"| R
  E["ExternalSecret orders-db<br/>refresh 10s"] -->|read| K
  E -->|secretStoreRef| S
  E -->|"write, owner"| X["Secret orders-db"]
  X -->|kubelet, ~1 min| F["/etc/orders files (0440)"]
  X -. "only at pod start" .-> V["env DB_PASSWORD"]
```

## The problem

Kubernetes Secrets are the delivery mechanism every workload understands, but they are a poor source of truth: base64 in etcd, copied into every namespace that needs them, edited by hand with `kubectl`, with no history and no rotation. Teams then commit them to Git "encrypted", or keep a wiki page of `kubectl create secret` commands.

External Secrets Operator keeps the Secret as a *cache* of the real store. The integration test shows the parts that matter:

| Step | Measured in the kind test |
|---|---|
| first sync after `kubectl apply` | `ExternalSecret` `Ready` within 120 s (seconds in practice) |
| rotation in OpenBao reaches the Secret | within the 10 s `refreshInterval` plus a reconcile, checked with a 90 s budget |
| rotation reaches the mounted file | after the kubelet's sync (about a minute), checked with a 180 s budget |
| rotation reaches the env var | never, until the pod restarts |
| a token for another service account | refused by OpenBao's role binding |
| delete the ExternalSecret | the owned Secret is garbage-collected |

## When to use it and when not to

**Use it** when the source of truth is a secret store (OpenBao/Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault) and workloads expect Kubernetes Secrets: Helm charts, operators, ingress TLS, image pull secrets. One operator, many stores, plain Secrets out.

**Use the Secrets Store CSI driver instead** when the secret must never be stored in etcd (it mounts straight from the store into the pod, optionally without creating a Secret). **Use the app's own client** ([03](../03-dynamic-db-credentials-openbao/)) for dynamic, per-instance credentials; a Secret shared by all replicas cannot be per-instance.

**Do not** use token auth (`tokenSecretRef` with a long-lived OpenBao token in a Secret) outside a lab: it recreates the problem ESO exists to solve. The lint rule rejects it.

## Requirements

**Functional**

- OpenBao's Kubernetes auth role `orders` accepts only tokens of `orders/orders-secrets-reader` with audience `openbao`, and gives a 10-minute token with read on `secret/data/orders` only.
- The `SecretStore` authenticates with a TokenRequest for that service account (no stored token); the `ExternalSecret` maps two properties to two keys of the Secret `orders-db`, refreshes every 10 s, owns the Secret, and keeps it if the entry is deleted in the store (`deletionPolicy: Retain`).
- The app mounts the Secret at `/etc/orders` with mode 0440 and reads it as files; the Python `MountedSecret` and the Java `MountedSecret` reload all keys together when the kubelet swaps `..data`.

**Non-functional**

- No Secret with data in any manifest; no secret value on any command line (values go to `bao kv put ... -` on stdin).
- Every object is valid against the Kubernetes and External Secrets CRD schemas (`kubeconform -strict`), and the objects fit together (the `lint` rules: references resolve, audiences match the OpenBao role, refresh ≤ 1 h, no world-readable or `subPath` secret mounts).

## How it works

The SecretStore ([k8s/20-external-secrets.yaml](k8s/20-external-secrets.yaml)) uses the Vault provider, which OpenBao implements:

```yaml
provider:
  vault:
    server: http://openbao.orders.svc:8200
    path: secret
    version: v2
    auth:
      kubernetes:
        mountPath: kubernetes
        role: orders
        serviceAccountRef:
          name: orders-secrets-reader
          audiences: ["openbao"]
```

ESO asks the API server for a short-lived token for `orders-secrets-reader` with audience `openbao` and logs in with it. OpenBao checks the token with the TokenReview API, using its own service account (bound to `system:auth-delegator` in [k8s/10-openbao.yaml](k8s/10-openbao.yaml)), and compares name, namespace and audience with the role ([k8s/configure-openbao.sh](k8s/configure-openbao.sh)):

```sh
bao write auth/kubernetes/role/orders \
  bound_service_account_names=orders-secrets-reader \
  bound_service_account_namespaces=orders \
  audience=openbao \
  token_policies=orders-read \
  token_ttl=10m
```

The audience matters: a token minted for the API server (the default audience) or for another service cannot be replayed against OpenBao, and an OpenBao token leak does not grant API-server access.

On the consuming side the kubelet writes the volume atomically: a new `..<timestamp>` folder, then one rename of the `..data` symlink. [mounted.py](python/secrets_eso/mounted.py) and [MountedSecret.java](java/src/main/java/dev/animesh/secobs/secrets/eso/MountedSecret.java) use that version as the reload trigger and replace all keys at once. Values that belong together, like a user name and its password, come from one `snapshot()`: two `get()` calls with a reload in between would mix two versions.

```python
def refresh(self) -> bool:
    version = self.current_version()            # os.readlink("..data")
    if version == self.version:
        return False
    values = {p.name: p.read_text() for p in sorted((self.folder / "..data").iterdir()) ...}
    if self.current_version() != version:       # swapped while we read: try again next time
        return False
```

[manifests.py](python/secrets_eso/manifests.py) holds the rules a schema cannot express, and cross-checks the SecretStore against the role in the setup script, so the two files cannot drift apart unnoticed.

## Run it

```bash
make lint                      # kubeconform + lint rules, no cluster needed
make cluster eso deploy        # kind, ESO 2.15.0, OpenBao, auth, first values, ExternalSecret, app
kubectl exec -n orders deploy/orders-app -- cat /etc/orders/db_password
make rotate                    # new values; the Secret's resourceVersion moves within ~10 s
make cluster-down
make unit regression java
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_eso_unit.py](tests/unit/test_eso_unit.py) | `MountedSecret` against a simulated kubelet (reload only on version change, a swap during the read is retried, plain folders work); the committed manifests pass every rule; ten mutations each trip their rule; role and audience must match the store; the setup script is valid shell; kubeconform with CRD schemas: 9 valid, 0 skipped |
| regression | [tests/regression/test_eso_inventory.py](tests/regression/test_eso_inventory.py) | objects, store auth, key mapping, volume mode, env refs and the OpenBao role vs [golden/inventory.json](tests/regression/golden/inventory.json) |
| integration (CI, kind) | [tests/integration/test_eso_kind.py](tests/integration/test_eso_kind.py) | ESO from the pinned chart syncs OpenBao into an owned Secret; file mode 440; rotation reaches the Secret and the file but not the env var; another service account's token is refused; deleting the ExternalSecret deletes the Secret |
| java | [MountedSecretTest.java](java/src/test/java/dev/animesh/secobs/secrets/eso/MountedSecretTest.java), [SecretControllerTest.java](java/src/test/java/dev/animesh/secobs/secrets/eso/SecretControllerTest.java) | the same reload rules; the Spring app's `/secret-version` moves to the new version within its refresh interval and never shows the value |

kind cannot run in the sandbox where this lesson was written, so the kind test is proven in CI (the `kind` job of [secrets.yml](../../../.github/workflows/secrets.yml)); everything else runs locally.

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| App never sees the rotated value | env var frozen after rotation | read files; reload on `..data` change, or restart on change (Reloader, a checksum annotation) |
| `subPath` mount never updates | lint rule | mount the whole volume |
| Long-lived store token in a Secret | lint rejects `tokenSecretRef` | Kubernetes auth with a bound service account and audience |
| Any pod can read the store | role bound to `default` or `*` | one service account per store, bound by name and namespace |
| Entry deleted in the store by mistake wipes the Secret | `deletionPolicy: Retain` | keep the last good value; alert on `SecretSyncedError`. A store that is only unreachable deletes nothing under any policy: the sync fails and is retried |
| Rotation storms the store | refresh every second | `refreshInterval` minutes to an hour; push-based refresh where the store supports it |
| Secret readable by every process in the pod | mode 0440 + `fsGroup` | tight `defaultMode`, non-root user |

## Real-world notes

- ESO is a cluster-wide controller with read access to the stores it is configured for: treat its namespace like the store itself. `ClusterSecretStore` is convenient and dangerous; namespaced `SecretStore`s with one service account each keep a compromised namespace from reading another's secrets.
- Secrets still land in etcd. Turn on encryption at rest with a KMS provider (the same envelope pattern as [05](../05-envelope-encryption/)) and restrict `get secret` in RBAC; `list` on secrets is effectively read on all of them.
- The kubelet's update delay is at most its sync period (one minute by default) plus the time a change takes to reach its cache. By default the kubelet watches the Secrets its pods mount, so that part is short; with `configMapAndSecretChangeDetectionStrategy: Cache` it is the cache TTL instead. Apps that must switch instantly (a revoked credential) watch the file; apps that cannot reload get a rolling restart on change.
- Teams standardise the `ExternalSecret` with templates (`spec.target.template`) to build connection strings or config files from several keys, so apps receive exactly the file they read and nothing else.
