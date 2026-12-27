# A04:2025 Cryptographic Failures: cracking MD5, cutting and pasting AES-ECB, using a key from the source, and predicting tokens from random

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, cryptography 51: AES, AES-GCM, Argon2id), Java 21 (Spring Boot 4.2.1, JCE, Spring Security Crypto for bcrypt), pytest 9, JUnit 5.
> `make test` from inside this folder; `make java` for both Spring Boot modules.

Part of [OWASP Top 10](../). Follows [A03 Software Supply Chain Failures](../a03-software-supply-chain-failures/), which used SHA-256 and Ed25519 correctly; this lesson shows what happens when the primitives are right and the choices around them are wrong. Next: [A05 Injection](../a05-injection/). Related in engineering-tutorials: [Spring Boot 4](https://github.com/ani27051982/engineering-tutorials/tree/main/spring/spring-boot/spring-boot-4).

![A04 architecture: three attacks in the middle (crack a leaked table with a 30-word dictionary, cut and paste ECB blocks from two crafted e-mail addresses, clone the random generator from invite codes) hit the vulnerable choices on the left (unsalted MD5 at about 0.3 microseconds per guess, an AES-128-ECB profile token with the key in the source, invite and reset tokens from random or java.util.Random) and fail against the fixed choices on the right (Argon2id at about 57 ms per guess, or bcrypt-12, each with a salt, AES-256-GCM with a random nonce and a required key, 256-bit tokens from the OS generator stored as SHA-256).](docs/architecture.png)

*Rendered by [`tools/render_diagrams.py`](../../../tools/render_diagrams.py) from [`docs/architecture.yaml`](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  A1[crack a leaked table] --> V1[md5, no salt]
  A2[cut and paste blocks] --> V2[AES-128-ECB<br/>key in the source]
  A3[clone the generator<br/>Java: 2 outputs<br/>Python: 624 outputs] --> V3[random / java.util.Random]
  A1 -->|no hit| F1[Argon2id / bcrypt-12]
  A2 -->|401| F2[AES-256-GCM<br/>key from config]
  A3 -->|400| F3[secrets / SecureRandom]
```

## The problem

Nobody in this lesson breaks AES or MD5's preimage resistance. Each attack uses a property the developer did not choose to rely on, and each needs seconds on a laptop ([`golden/attack_matrix.json`](tests/regression/golden/attack_matrix.json)):

| Choice | Attack | Vulnerable result | Fixed result |
|---|---|---|---|
| `md5(password)`, no salt | dictionary against a leaked table | 3 of 3 accounts cracked from a 30-word list; two users with `Summer2026!` have the **same** hash | no hit; equal passwords get different hashes |
| AES-ECB for a `email=...&uid=10&role=user` token | register two crafted e-mail addresses, splice their ciphertext blocks | `GET /me` says `role: admin` | 401 (GCM tag check fails) |
| ECB at all | 32 repeated characters in the e-mail | 5 ciphertext blocks, only 4 distinct: the structure of the plaintext shows | 7 blocks, 7 distinct |
| AES key as a constant | mint a token with the key from the source or the jar | `role: admin` for the victim | 401: the key is per deployment |
| `random.Random` / `java.util.Random` for tokens | read invite codes, rebuild the generator, compute the victim's reset token | account taken over (Java from **one** invite code, Python from 156) | 400; the token is 256 bits from the OS |

The cost difference that makes a leaked table safe or not: one MD5 guess costs about 0.3 µs from Python on one core (a GPU does billions per second); one Argon2id verification with RFC 9106's parameters costs about 57 ms here, a factor of more than 100,000 (the unit test asserts at least 1,000).

## When to use it and when not to

**Use**

- **Argon2id** (or bcrypt at cost 12 or more, or scrypt) for passwords, with a per-hash salt, stored in a self-describing format (`$argon2id$v=19$m=65536,t=3,p=4$...`, `$2a$12$...`) so the cost can be raised and old hashes upgraded on login.
- **An AEAD** (AES-GCM, ChaCha20-Poly1305) for anything you encrypt and later trust: a fresh 96-bit nonce per message, associated data that names the purpose (`profile-v1`), and the tag checked before anything is parsed.
- **Keys from outside the code**: a secret manager, KMS, or at least the environment, checked at startup, rotated without a release.
- **The OS CSPRNG** (`secrets`, `SecureRandom`) for every token, id or code an attacker must not guess, and store only a hash of long-lived tokens.

**Do not**

- Encrypt where you only need integrity. If the client may read the profile, a signed token (HMAC or Ed25519) is simpler; encryption without authentication is never enough.
- Use ECB for anything longer than one block, or reuse a GCM nonce with the same key (that leaks the authentication key).
- Use SHA-256 alone for passwords. It is salted easily but it is fast, which is the problem.
- Seed a CSPRNG yourself or "improve" one by mixing in the time.

## Requirements

**Functional (checked by the tests)**

- Four HTTP attacks (ECB cut-and-paste, ECB block repetition, hard-coded key, reset-token prediction) succeed against both vulnerable apps and fail against both fixed apps, in-process and against live uvicorn and Spring Boot servers.
- The same reset-token attack works against Java (state from the first two 32-bit outputs, 65,536 candidates, checked against the next two) and Python (624 outputs untempered into the Mersenne Twister state).
- A leaked vulnerable table cracks with a 30-word dictionary; the fixed table is salted (different hashes for equal passwords) and Argon2id verification is at least 1,000 times slower than MD5.
- Fixed tokens: changing one byte gives 401; a reset token is 43 characters, stored as SHA-256, works once.
- The fixed apps refuse to start without a 32-byte base64 key (`OWASP_A04_PROFILE_KEY`, `lesson.profile-key`).

**Non-functional**

- No key in a fixed file; the only key in the repository is the deliberately published `dev-only-key-16b` of the vulnerable apps.
- Python unit and regression tests in about 6 s (Argon2id is meant to be slow) with 100% line coverage; Java modules at least 90%; integration in about 10 s.

## How it works

**1. Passwords.**

```python
# vulnerable                                        # fixed
hashlib.md5(password.encode()).hexdigest()          Argon2id(salt=os.urandom(16), length=32, iterations=3,
                                                             lanes=4, memory_cost=64 * 1024).derive_phc_encoded(pw)
                                                    Argon2id.verify_phc_encoded(password.encode(), encoded)
```

```java
MessageDigest.getInstance("MD5").digest(...)        // vulnerable
new BCryptPasswordEncoder(12).encode(password)      // fixed: "$2a$12$" + 22-char salt + hash
```

bcrypt reads at most 72 bytes of a password, and Spring's encoder throws an `IllegalArgumentException` for more. The Java service therefore checks the length in bytes first (37 letters `é` are already 74) and answers 422; a password reset with a password that is too long leaves the token valid. Argon2id has no such limit.

**2. ECB cut-and-paste.** ECB encrypts each 16-byte block on its own, so blocks can be moved between ciphertexts. The attacker registers two addresses:

```text
A: "email=AAAAAAAAAA" | "admin\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b" | "&uid=10&role=user..."
B: "email=mal@evil.t" | "est&uid=10&role=" | "user\x0c..."
forged = B[0:32] + A[16:32]   ->   "email=mal@evil.test&uid=10&role=admin"
```

Block 1 of A is exactly what the last block of an `admin` token looks like, padding included; blocks 0-1 of B end in `role=`. The vulnerable server decrypts the splice without complaint. AES-GCM authenticates the whole ciphertext, so the fixed server rejects any splice, any bit flip and any token made with another key:

```python
nonce = os.urandom(12)
token = nonce + AESGCM(key).encrypt(nonce, body, b"profile-v1")
AESGCM(key).decrypt(raw[:12], raw[12:], b"profile-v1")      # InvalidTag -> 401
```

```java
Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, raw, 0, 12));
c.updateAAD(AAD);
c.doFinal(raw, 12, raw.length - 12);                         // AEADBadTagException -> 401
```

**3. The key in the source.** `SECRET_KEY = b"dev-only-key-16b"` is in the Python module and in `Accounts.class` inside the Java jar (`strings` finds it). The attack script carries the same constant and forges `role=admin` for the victim. The fixed apps load the key from configuration and do not start without it.

**4. Predictable tokens.** `java.util.Random` keeps a 48-bit state and returns its top 32 bits. Given two consecutive `nextInt()` values, only the 16 hidden bits are unknown:

```python
for low in range(1 << 16):
    seed = (o1 << 16) | low
    if (((seed * 0x5DEECE66D + 0xB) & MASK) >> 16) == o2:
        return (seed * 0x5DEECE66D + 0xB) & MASK          # the whole state: every later token
```

One 128-bit invite code is four outputs, so a single invite gives the state, and the next four outputs are the victim's reset token. Python's Mersenne Twister needs 624 outputs (156 invite codes); undoing its output tempering (`untemper`) gives back the 624 state words, and `random.Random.setstate` turns them into a clone. Both generators are documented as unsuitable for security; the fix is the OS generator:

```python
secrets.token_urlsafe(32)                                    # 256 bits, 43 characters
```

```java
new SecureRandom().nextBytes(b); Base64.getUrlEncoder().withoutPadding().encodeToString(b);
```

and the fixed apps store `sha256(token)` and compare in constant time, so a database read does not hand out live reset links. "Works once" has to hold for two requests at the same moment too: comparing the token and removing it are one decision (`resets.pop` in Python, `resets.remove(email, stored)` in Java), and only the request that removed it may set a password.

## Run it

| Target | What it does |
|---|---|
| `make test` | all Python tests |
| `make unit` / `make regression` / `make integration` | one level |
| `make golden` | rewrite the golden files after a deliberate change |
| `make java` | `mvn verify` for both modules |
| `make run-vulnerable` / `make run-fixed` | uvicorn on 127.0.0.1:8401 / 8402 (the fixed one gets a fresh key) |
| `make run-java-vulnerable` / `make run-java-fixed` | Spring Boot on 127.0.0.1:8403 / 8404 |

## What the tests prove

| Test file | Level | What it proves |
|---|---|---|
| [`tests/unit/test_a04_exploits_unit.py`](tests/unit/test_a04_exploits_unit.py) | unit | 4 attacks x 2 apps; the Mersenne Twister clone; `untemper` inverts Python's output; the LCG recovery; MD5 table cracks and shows equal passwords; Argon2id is salted and at least 1,000x slower; GCM tamper gives 401; reset tokens work once, also when sent twice at once; two registrations at once keep the first password; the key is required |
| [`tests/regression/test_a04_regression.py`](tests/regression/test_a04_regression.py) | regression | the attack matrix and the stored formats (MD5 hex, Argon2id parameters, salt and hash lengths) |
| [`tests/integration/test_a04_live_servers.py`](tests/integration/test_a04_live_servers.py) | integration | the same attacks against uvicorn and the Spring Boot jars; the Java takeover uses `java.util.Random` recovery |
| [`vulnerable/java/.../A04VulnExploitTest.java`](vulnerable/java/src/test/java/dev/animesh/secobs/owasp/a04/vuln/A04VulnExploitTest.java) | JUnit | cut-and-paste admin, repeated blocks, key in the jar, reset-token prediction from one invite, MD5 cracking |
| [`fixed/java/.../A04FixedExploitTest.java`](fixed/java/src/test/java/dev/animesh/secobs/owasp/a04/fixed/A04FixedExploitTest.java) | JUnit | the same attacks fail; bcrypt `$2a$12$` with distinct salts; tamper gives 401; tokens are digested and single-use, also when sent four times at once; passwords over 72 bytes get 422; no start without a key |

## Failure modes

| What breaks in production | How this lesson shows it | Fix |
|---|---|---|
| A database dump turns into passwords | 3 of 3 MD5 hashes crack from 30 words | Argon2id/bcrypt with salt; rehash old formats on the next successful login |
| Encrypted but not authenticated data is trusted | ECB splice gives `role=admin` | AEAD, or a signature if confidentiality is not needed |
| Keys in code, images or config repositories | the vulnerable key mints admin tokens | secret manager or KMS; refuse to start without a key; scan repositories for keys |
| Non-cryptographic randomness for tokens | one invite code predicts every Java token; 156 predict every Python token | `secrets` / `SecureRandom`; lint for `random` and `java.util.Random` in security code |
| Long-lived tokens stored in clear | (avoided) fixed apps store SHA-256 of reset tokens | hash tokens at rest; expire and invalidate on use |
| Nonce reuse with GCM | not shown: every token gets `os.urandom(12)` | random 96-bit nonces with a bounded number of messages per key, or a counter, or AES-GCM-SIV |

## Real-world notes

- **Migrations are the hard part.** Moving from MD5 to Argon2id without forcing resets: wrap the old hash (`argon2id(md5(pw))`) at once, then replace it with a plain Argon2id hash on the next login. The PHC string format makes both kinds visible in one column.
- **Tune the cost to your login traffic.** 57 ms and 64 MiB per verification is cheap for a person and expensive for a cracker, but it is real CPU and memory under a credential-stuffing burst; rate limiting (A07) and the hash cost are designed together.
- **Prefer libraries that make the choice for you.** Tink, libsodium and the `cryptography` AEAD classes expose "encrypt this with a key" with the nonce and tag handled; most production crypto bugs come from assembling modes by hand.
- **Keys live in KMS, data keys are wrapped.** Envelope encryption (a KMS key wraps per-tenant or per-object data keys) gives rotation and audit without decrypting everything again.
- **Static analysis catches most of this.** Semgrep and CodeQL rules flag `MD5`, `AES/ECB`, `java.util.Random` in token code and string literals passed as keys.
