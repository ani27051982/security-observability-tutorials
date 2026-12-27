# Envelope encryption: a data key per record, a rotating key-encryption key, and re-wrap without re-encrypting

Author: Animesh Kumar Dubey

> Python 3.13 with `cryptography` 51 (AES-256-GCM), Java 21 with Tink 1.24, OpenBao 2.7.4 transit engine as a KMS. From this folder: `make test`; `make java`; `make run` then `make demo`.

Last lesson of [security/secrets](../). The earlier lessons protect secrets that *are* the credential ([02](../02-config-and-twelve-factor/), [03](../03-dynamic-db-credentials-openbao/)); this one protects data with keys, using the same OpenBao as [03](../03-dynamic-db-credentials-openbao/) and the pattern Kubernetes uses for Secrets at rest ([04](../04-kubernetes-external-secrets/)).

![Each record holds a ciphertext under its own DEK and the DEK wrapped by the KEK; encrypt creates a new DEK per record; the rewrap job unwraps with the old KEK version and wraps with the primary, replacing only the wrapped DEK](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  P[plaintext] -->|"AES-256-GCM, AAD = record id"| C[ciphertext]
  D[new DEK per record] --> C
  D -->|wrap| W["wrapped DEK (KEK v1)"]
  K1[KEK v1] -.-> W
  W -->|"rotate KEK, rewrap: unwrap v1, wrap v2"| W2["wrapped DEK (KEK v2)"]
  C -->|untouched| C
```

## The problem

Encrypt a table with one key and that key's rotation becomes a migration: read every row, decrypt, encrypt, write. For a 2 TB table that is days of I/O, a window in which rows are under two keys, and a reason nobody rotates. Encrypting directly with a KMS does not scale either: every row is a network call, and KMS payload limits are kilobytes.

Envelope encryption splits the job:

| Key | What it encrypts | Where it lives | Rotation cost |
|---|---|---|---|
| DEK (data encryption key) | one record | next to the record, wrapped | never rotated: the record gets a new one if rewritten |
| KEK (key-encryption key) | DEKs only (32 bytes each) | KMS / HSM / OpenBao transit, never exported | re-wrap 60 bytes per record |

The regression test measures it for five records totalling 1,111,100 bytes: rotation rewrites **300 bytes** of wrapped DEKs and leaves **1,111,180 bytes** of ciphertext unread and unwritten (0.027% of the bytes; [golden/rotation_cost.json](tests/regression/golden/rotation_cost.json)). The tests compare SHA-256 of every ciphertext before and after the re-wrap: identical, in Python, in Java (the same `byte[]` object) and through OpenBao.

## When to use it and when not to

**Use it** for application-level encryption of sensitive fields and blobs (payment details, documents, PII columns), for anything stored in object storage you do not fully trust, and whenever "rotate the key yearly" is a compliance requirement. It is how AWS KMS, GCP KMS, Tink and Kubernetes' KMS provider work.

**Use the KMS directly** for a handful of small secrets (a few kilobytes, low volume); envelope adds code for no benefit.

**Do not** reuse one DEK for everything: AES-GCM with random 96-bit nonces should not encrypt more than about 2^32 messages under one key, and one leaked DEK then exposes everything. A DEK per record (or per file, or per tenant and day) keeps both bounded.

## Requirements

**Functional**

- `encrypt` makes a new 256-bit DEK per record, encrypts with AES-256-GCM and the record id as associated data, and wraps the DEK with the primary KEK (also with the record id as associated data).
- `decrypt` unwraps with whichever KEK version wrapped the DEK; after a rotation old records stay readable.
- `rewrap` replaces only the wrapped DEK and KEK version; nonce and ciphertext are unchanged.
- Retiring old KEK versions after a re-wrap leaves every record readable; retiring before it, or reading a backup taken before it, fails (`KeyRetired`, HTTP 410).
- The same flows work with a local key ring, with a Tink keyset (Java), and with OpenBao's transit engine (`rotate`, `min_decryption_version`).

**Non-functional**

- A flipped ciphertext bit or a ciphertext moved to another record fails authentication (`InvalidTag`, `GeneralSecurityException`, or OpenBao refusing to unwrap).
- The KEK never leaves the KMS in the transit setup; the application only ever holds DEKs.

## How it works

Python ([envelope.py](python/secrets_envelope/envelope.py)):

```python
def encrypt(kek, plaintext, context):
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, context)
    version, wrapped = kek.wrap(dek, context)
    return Envelope(version, wrapped, nonce, ciphertext)

def rewrap(kek, env, context):
    if env.kek_version == kek.primary():
        return env
    dek = kek.unwrap(env.kek_version, env.wrapped_dek, context)
    version, wrapped = kek.wrap(dek, context)
    return replace(env, kek_version=version, wrapped_dek=wrapped)   # nonce and ciphertext reused
```

The KEK is an interface with two implementations ([kek.py](python/secrets_envelope/kek.py)): `LocalKeyRing` (versioned AES keys in memory, `retire_below` deletes them) and `TransitKek`, where `wrap` is `transit/encrypt/orders-kek` and OpenBao returns `vault:v<version>:...`, `rotate` is `transit/keys/orders-kek/rotate`, and retiring is `min_decryption_version`.

Java with Tink ([EnvelopeCipher.java](java/src/main/java/dev/animesh/secobs/secrets/envelope/EnvelopeCipher.java)): the DEK is itself a Tink keyset, and Tink's encrypted-keyset format is the wrapped DEK:

```java
KeysetHandle dek = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
byte[] ciphertext = dek.getPrimitive(RegistryConfiguration.get(), Aead.class).encrypt(plaintext, context);
byte[] wrapped = TinkProtoKeysetFormat.serializeEncryptedKeyset(dek, aead, context);   // KekRing.wrap: aead is the KEK
```

The KEK ([KekRing.java](java/src/main/java/dev/animesh/secobs/secrets/envelope/KekRing.java)) is a Tink keyset; rotation adds a key and makes it primary. Tink prefixes every ciphertext with the 5-byte id of the key that made it, so the keyset's `Aead` decrypts with old keys and encrypts with the primary without any version bookkeeping. Deleting the non-primary keys is the retirement.

## Run it

```bash
make run           # or: ORDERS_BAO_ADDR=... ORDERS_BAO_TOKEN=... make run   (OpenBao transit as the KEK)
make demo          # PUT, raw envelope, rotate, rewrap, retire, GET
make run-java      # the Tink version on :8080 (URL=http://127.0.0.1:8080 make demo; retire is POST /admin/retire)
make unit regression integration java
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_envelope_unit.py](tests/unit/test_envelope_unit.py) | round trip; a new DEK and nonce per record; tampering and moving fail; 50 records × 10 kB survive rotation, re-wrap rewrites 3,000 bytes with identical ciphertext hashes; retire after re-wrap keeps them readable and shreds old backups; JSON format; the transit adapter (faked) honours `min_decryption_version`; a write during the re-wrap and a rotation during a wrap lose nothing; the primary cannot be retired; the API returns 410 for a record left on a retired key |
| regression | [tests/regression/test_envelope_costs.py](tests/regression/test_envelope_costs.py) | bytes rewritten vs untouched for a fixed data set, and the envelope's shape |
| integration | [tests/integration/test_envelope_transit.py](tests/integration/test_envelope_transit.py) | real OpenBao transit: wrap with AAD, wrong AAD refused, rotate, re-wrap 20 × 4 kB records with byte-identical data, retire v1 and read everything, a pre-rewrap backup is refused; the API on transit |
| java | [EnvelopeCipherTest.java](java/src/test/java/dev/animesh/secobs/secrets/envelope/EnvelopeCipherTest.java), [RecordControllerTest.java](java/src/test/java/dev/animesh/secobs/secrets/envelope/RecordControllerTest.java) | the same with Tink: rewrap returns the same ciphertext array, deleting old keys shreds backups; a write during the re-wrap and a rotation during a wrap lose nothing; HTTP flow and 410 |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Old KEK retired before the re-wrap finished | 410 / `KeyRetired` | re-wrap, verify `records_by_kek_version` has one entry, wait until requests that wrapped their DEK before the rotation have finished (a slow write can still land under the old key), verify again, then retire |
| The re-wrap job overwrites a newer write | a write during the job is kept | compare and swap per row, then read it again |
| Record labelled with the wrong KEK version | a rotation in the middle of a wrap | take the key and its version in one read; a wrong label survives the re-wrap and dies with the old key |
| Retiring one version too many | 400, `latest key version is 2` | refuse to retire the primary, as OpenBao does |
| Backups still wrapped by a retired KEK | pre-rewrap backup unreadable | keep old KEK versions as long as backups need them, or re-wrap backups too; or use it on purpose to shred |
| Ciphertext swapped between records | AAD = record id fails it | bind context (id, tenant, column) as associated data in both layers |
| One DEK for everything | — | a DEK per record/object; cache unwrapped DEKs briefly to save KMS calls |
| KMS call per read is slow | — | cache DEKs in memory with a TTL; KMS latency only on cache misses |
| DEK leaked from memory | — | short-lived caches, no DEKs in logs; the KEK never leaves the KMS |

## Real-world notes

- AWS KMS `GenerateDataKey`, GCP Cloud KMS with Tink, Azure Key Vault wrap/unwrap and OpenBao transit `datakey/plaintext` all implement this split. OpenBao and Vault transit also have `rewrap`, which re-encrypts a wrapped value under the latest key without ever returning the plaintext DEK to the app; it does not take associated data, so this lesson unwraps and wraps instead.
- Re-wrap jobs run in batches with a checkpoint (`WHERE kek_version < :primary LIMIT 1000`) and are idempotent, so they can be stopped and resumed; the `kek_version` column makes progress a single `GROUP BY`. The job runs while requests write, so each row is written back only if it is still the row that was read (`UPDATE ... WHERE id = :id AND dek = :old_dek`): a plain update would put the old data back over a newer write.
- Crypto-shredding is a feature: one KEK per tenant makes "delete all of tenant X's data, including backups" a single key deletion.
- Searching encrypted fields needs a separate blind index (an HMAC of the normalised value under its own key); never deterministic encryption under the DEK.
