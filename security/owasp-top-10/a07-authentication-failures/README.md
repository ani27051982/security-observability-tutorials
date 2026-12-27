# A07 Authentication Failures: credential stuffing, a timing oracle, session fixation and a skippable MFA step, attacked and fixed

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, `hashlib.scrypt`) and Java 21 (Spring Boot 4.2.1 on Tomcat,
> PBKDF2-HMAC-SHA256 from the JDK). Both versions store passwords correctly; the lesson is
> everything around the hash. Run `make test` from this folder (Python), `make java` for JUnit.

Part of [OWASP Top 10:2025](../README.md). Previous: [A06 Insecure Design](../a06-insecure-design/).
Next: [A08 Software and Data Integrity Failures](../a08-software-and-data-integrity-failures/).
Related in engineering-tutorials: [rate-limiting](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/rate-limiting)
(the sliding windows behind the throttle, and how to share them across instances with Redis).

![The attacker's four attacks meet the fixed login: throttle first, always one scrypt, a new session id; the session moves from mfa_pending to authenticated only after a TOTP code, and the cookie is __Host-sid](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py`.*

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim browser
  participant S as Login service (fixed)
  A->>S: POST /login x20 from one address (leaked pairs)
  S-->>A: 401 "invalid username or password" (same for every user)
  A->>S: attempt 21
  S-->>A: 429 Retry-After: 600
  A->>V: plants __Host-sid=X (at the victim's own browser, say)
  V->>S: POST /login alice + password, Cookie X
  S-->>V: Set-Cookie __Host-sid=Y (X deleted), state mfa_pending
  A->>S: GET /me, Cookie X
  S-->>A: 401
  V->>S: POST /mfa 6-digit TOTP
  S-->>V: Set-Cookie __Host-sid=Z, state authenticated
```

## The problem

Strong password hashing protects a database dump. It does nothing against an attacker who logs in
through the front door with passwords leaked from some other site: credential stuffing is the
most common account-takeover technique because people reuse passwords, and a combo list of a
billion pairs costs almost nothing. Measured against this lesson's two services:

| Attack | Vulnerable | Fixed |
|---|---|---|
| 25 leaked pairs from one address, bob's reused password is the 25th | **bob taken over**; no 429 | 20 x 401, then 429 `Retry-After: 600`; the 25th pair is never checked |
| Which usernames exist? (messages) | `404 no such user` vs `401 wrong password` | one message for every failure |
| Which usernames exist? (timing over HTTP, median of 7) | known **141.5 ms**, unknown **1.0 ms** | 154.5 ms and 154.8 ms |
| Plant a session id, wait for the victim to log in | attacker's `/me` returns alice (cookie **and** `;jsessionid=` URL in Java) | planted id deleted, attacker gets 401 |
| Register with `123456` | 201 | 422 `password must be 12 to 128 characters` |
| Log in with the password, skip TOTP | `/me` returns alice, `"mfa": false` | 401 until a code is verified |
| Guess TOTP codes with a stolen password: 6 logins, 5 wrong codes each | 30 x 401, then the right code gets in | 10 x 401, then 429 `Retry-After: 86400`, also for the right code; a used code cannot be replayed |

The table is recorded in [tests/regression/golden/attack_matrix.json](tests/regression/golden/attack_matrix.json);
the timing row is from the integration test with the production hashing cost.

## When to use it and when not to

**Use all five controls** on any password login a person uses. They cost little: three counters,
one dummy hash per failed unknown-user login, one cookie attribute set, one state field.

**Not enough on its own** when the attacker controls many addresses (residential proxy networks
spread a combo list over 100,000 IPs, so 20 per address never triggers). Then the controls that
still work are the per-username lockout, a check of new and changed passwords against breached
lists (k-anonymity range queries, as Have I Been Pwned offers), bot detection, and above all MFA
or passkeys, which make a correct password insufficient. **Prefer passkeys** (WebAuthn) for new
systems: they remove credential stuffing, phishing and the TOTP step's shared secret at once.

## Requirements

Functional (checked by the tests, Python and Java):

- Every failed login answers 401 `invalid username or password`, whether or not the user exists.
- 5 failures for one submitted username lock it for 15 minutes (429, `Retry-After: 900`), for real
  and unknown usernames alike; 20 failures from one client in 10 minutes throttle that client.
  An attempt counts before its hash, so 15 parallel guesses still get 5 answers.
- The counters forget a name when its latest failure leaves the window, and a refused attempt adds nothing, so
  made-up names cannot fill the memory. Usernames longer than 128 characters answer 422 before they are counted.
- A login, registration or code without a required field answers 422, never 500.
- An unknown username costs one full password hash (median within 0.5x-2x of a known one).
- Login creates a new session id and deletes the one the browser brought; MFA rotates it again.
  The cookie is `__Host-sid; Secure; HttpOnly; SameSite=Lax; Path=/` with no `Domain`; Java accepts
  session ids from cookies only (`server.servlet.session.tracking-modes=cookie`).
- New passwords are 12-128 characters, not on the common-password list, and do not contain the username.
- Two registrations of one name at the same moment give one 201 and one 409, and the first password stays.
- A session ends after 15 minutes without a request, and is then deleted even if its browser never comes back.
- `/me` requires `stage == authenticated`; TOTP (RFC 6238, test vectors from its appendix B)
  accepts one step of drift, rejects a step already used, and allows 5 wrong codes per session.
- 10 wrong codes for one user within 24 hours, over all logins and sessions together, answer 429 with
  `Retry-After` until the oldest is 24 hours old. A right code clears the count; a right password does not.

Non-functional:

- scrypt n=2^14, r=8, p=5 (one of OWASP's equivalent options to 2^17/8/1, 16 MiB) in Python,
  PBKDF2-HMAC-SHA256 with 600,000 iterations in Java; tests lower the cost explicitly.
- The vulnerable app binds to 127.0.0.1 and is started only by tests.

## How it works

### 1. One error, two counters, checked before the hash

```python
# fixed/python/owasp_a07_fixed/app.py
wait = attempt(body.username, client)                 # per submitted username and per client address
if wait is not None:
    raise HTTPException(429, "too many attempts", headers={"Retry-After": str(wait)})
user = accounts.get(body.username)
salt, expected = (user.salt, user.pw_hash) if user else (dummy_salt, dummy_hash)
ok = hmac.compare_digest(hash_password(body.password, salt, scrypt_p), expected) and user is not None
if not ok:
    raise HTTPException(401, GENERIC)                 # attempt() has already counted it
succeeded(body.username, client)                      # a right password takes the attempt back
```

Counting the *submitted* username (not the account) is what keeps the lockout from becoming an
enumeration oracle of its own: `nobody` locks after 5 tries exactly like `alice`. The vulnerable
version returns `404` before hashing, which leaks existence twice: in the message and in 140 ms of
missing work. Java does the same in `LoginThrottle` (synchronized deques per key, `Clock` injected).

`attempt()` checks and counts in one step under a lock. Checking first and counting after the hash
looks the same but is not: the hash takes about 150 ms, and guesses that arrive in that time all see
the old count, so more than 5 of 15 parallel guesses were checked. The price of counting first is
small: a login that is still being hashed counts as a failure until it succeeds, so a sixth
simultaneous login for one name is refused even if every password is right.

Counting names that do not exist has a price as well: the attacker chooses the keys. The first version kept every
name for ever, in Python even those of a client that was already refused, so 60 made-up names left 60 entries and a
script could fill the memory. Now each name moves to the end when it fails, which keeps the names in the order of
their latest failure, and every check drops expired ones from the front:

```python
start = clock() - window
while failures and next(iter(failures.values()))[-1] <= start:
    failures.popitem(last=False)      # its latest failure has expired, so it can no longer refuse anybody
```

Nothing is scanned, and only names that can no longer lock anything are dropped. The tests compare the answers with
counters that never forget (1,500 random logins in Python, 20,000 in Java). What remains is at most 40 names of
128 characters per client address: 20 attempts per 10 minutes, each remembered for 15. A fixed maximum of names would
be simpler, but it opens a hole: a flood of made-up names would push out the count of the account under attack.

### 2. Session fixation: never promote a session the browser brought

```java
// vulnerable/java/.../AuthController.java
HttpSession session = request.getSession(true);   // same id the browser came with
session.setAttribute("user", c.username());

// fixed/java/.../AuthController.java
HttpSession old = request.getSession(false);
if (old != null) old.invalidate();                // whatever session the browser brought is gone
HttpSession session = request.getSession(true);
...
request.changeSessionId();                        // after MFA: new id, same attributes
```

The JUnit test plants a real `JSESSIONID` from the attacker's own `GET /login` and replays it after
the victim logs in over real HTTP: 200 with alice on vulnerable, 401 on fixed. Tomcat's default
also accepts `;jsessionid=<id>` in the URL, so a link is enough to plant it; the fixed app sets
`tracking-modes=cookie`. The `__Host-` cookie prefix makes browsers refuse the cookie unless it is
`Secure`, `Path=/` and has no `Domain`, which shuts the "sibling subdomain sets the parent's
cookie" route. Spring Security does the rotation for you (`sessionFixation().changeSessionId()` is
the default); the lesson writes it out so you can see what is being protected.

### 3. MFA is a state, not a flag that nobody reads

```python
# after the password: stage = "mfa_pending"; /me answers 401
with counting:                                   # one lock: check, compare and count are one step
    wait = wait_for(mfa_failures, user.username, MAX_MFA_FAILURES_PER_USER, MFA_WINDOW_SECONDS)
    if wait is not None:                         # before the comparison: a right guess must not work now either
        raise HTTPException(429, "too many wrong codes", headers={"Retry-After": str(wait)})
    for step in (-1, 0, 1):
        counter = int(now // 30) + step
        if counter > user.last_totp_step and hmac.compare_digest(
                body.code.encode(...), totp(user.totp_secret, counter * 30).encode()):
            user.last_totp_step = counter        # a used code cannot be replayed
            mfa_failures.pop(user.username, None)
            ...new_session(response, {"user": user.username, "stage": "authenticated"})
    count(mfa_failures, user.username)           # per user: survives new logins and parallel sessions
    s["mfa_attempts"] += 1                       # per session: the 5th wrong code ends it
```

**A limit per session is not a limit.** Six digits are 10^6 codes and 3 are valid at any time, so one
blind guess succeeds with probability 3 x 10^-6, and the 5 guesses of one session with 1.5 x 10^-5.
That looks safe, but the attacker this step exists for already has the password, and every new login
opens a session with 5 fresh guesses. An even chance takes about 231,000 guesses or 46,000 logins; at
about 150 ms per login that is two hours on one connection. The count that matters belongs to the user:

- With 10 wrong codes per 24 hours the chance is at most 3 x 10^-5 per day (1 in 33,000). It is not
  zero: an attacker who keeps going for a year makes 3,650 guesses and gets in with a chance of about 1.1%.
- A right code clears the count, so each time the owner logs in the attacker has 10 new guesses. A right
  password must not clear it, because that is what the attacker has.
- The limit can be turned against the owner. Anyone with the password can use up the 10 guesses and keep
  the owner from finishing a new login for as long as they repeat it, even with the right code. A
  shorter window would not end that, and it would give more guesses: 10 per 15 minutes is 960 per
  day, a 65% chance within a year. Sessions that finished MFA keep working, and nobody without the
  password can cause the lock.
- So treat this 429 as an alarm, not only as a limit: 10 wrong codes after a right password mean that the
  password is known or a phone's clock is wrong. Tell the owner, and let them change the password
  after an identity check, which should also clear the count: that ends the attack and the lock. The
  lesson has no such recovery endpoint.

The vulnerable `/mfa` compares with `==` (Java `String.equals`); the fixed versions use
`hmac.compare_digest` and `MessageDigest.isEqual`. Over a network that difference is nanoseconds
and not measurable in a test, so the lesson checks it in the source (an AST test in Python) and
proves the timing leak that *is* measurable: the missing hash for unknown users.

### 4. A password policy that follows NIST SP 800-63B

Length (12-128, so passphrases fit; the upper limit is there to bound the input, not the hashing time:
scrypt and PBKDF2 first shorten a long password, so 1 MB costs about 2 ms more here), a deny list of
common and breached passwords, and no composition rules or forced rotation, which make passwords
more predictable (`Summer2025!` is on the list). `bob` predates the policy and still has
`Password1`: policies only apply at the next change, which is why the throttle and MFA matter.

## Run it

```bash
make test             # Python unit, regression and integration
make unit             # in-process: stuffing, lockout, timing (p=1), fixation, policy, MFA (~12 s)
make integration      # both services under uvicorn with production scrypt; timing over a socket
make java             # JUnit: MockMvc plus fixation over real HTTP against Tomcat
make run-vulnerable   # http://127.0.0.1:8607
```

## What the tests prove

| Test file | Level | Proves |
|---|---|---|
| `tests/unit/test_a07_authentication_unit.py` | unit | RFC 6238 vectors; stuffing works and enumerates on vulnerable, stops at attempt 21 on fixed; lockout identical for real and unknown users and expires after 15 min; timing ratio >4x vs 0.5x-2x; fixation; cookie attributes; password policy; MFA enforced, drift, replay, 5 wrong codes per session and 10 per user over new logins and parallel sessions, cleared by a right code or after 24 hours; parallel password guesses stay under the lockout; made-up names are forgotten, and forgetting changes no answer; half a surrogate pair is a wrong password, not a 500; idle timeout, also for sessions nobody comes back to; two registrations at once; `==` vs `compare_digest` in the AST |
| `tests/regression/test_a07_attack_matrix_regression.py` | regression | status sequences, error messages, normalised `Set-Cookie`, policy results and code guessing over 6 logins match `golden/attack_matrix.json` |
| `tests/integration/test_a07_login_over_http_integration.py` | integration | the timing oracle over a socket with production cost (~150 ms vs ~1 ms), fixation with raw `Cookie` headers |
| `vulnerable/java/.../LoginExploitTest.java` | JUnit | the same attacks on Spring MVC, fixation by cookie and by `;jsessionid=` URL over real HTTP |
| `fixed/java/.../LoginThrottleTest.java` | JUnit | the counters forget what has expired, and 20,000 random attempts get the same answers as without forgetting |
| `fixed/java/.../LoginDefenceTest.java` | JUnit | throttle, lockout, both also under parallel guesses, timing, policy, MFA state machine, wrong codes per session and per user, `changeSessionId`, cookie attributes, URL ids ignored, two registrations at once, missing fields and long names are 422 |

## Failure modes

| What breaks in production | How it shows up | Fix |
|---|---|---|
| Counters in process memory, 4 replicas behind a load balancer | each replica allows 20 per client: 80 | keep counters in Redis (sliding window, see rate-limiting) or at the gateway |
| Counters keyed by what the attacker types | made-up names stay in memory until the process dies | drop expired names on every check, bound the length of a name, count nothing for refused attempts |
| Client address taken from `X-Forwarded-For` without a trusted proxy list | attacker sends a new XFF per request, throttle never fires | trust XFF only from your own proxies (the lesson uses the socket address) |
| Lockout used as a weapon | an attacker locks every account with 5 bad tries each | short lockouts with `Retry-After`, allow login from known devices, rely on MFA rather than long locks |
| Wrong codes counted in the session | an attacker with the password logs in again after every 5 guesses; each session looks normal | count per user, clear only on a right code, alert on the 429 |
| Check the counter, do slow work, then count | parallel guesses all pass the check | count before the work, or an atomic increment (Redis `INCR`) whose result decides |
| Look for the name, hash for 150 ms, then store the account | two registrations of one name at once both answer 201, and the second password replaces the first | store with "only if absent" (`setdefault`, `putIfAbsent`, a `UNIQUE` column) and let its result decide |
| Idle sessions deleted only when their id comes back | the store grows with every login whose browser was closed | delete expired sessions on each new login, or let the store do it (Redis `EXPIRE`, Tomcat's background thread) |
| Different code paths for unknown users | 140 ms timing difference, measurable from the internet | dummy hash, same response; also on password reset and registration ("email taken") |
| Session id kept at login, or URL session ids allowed | fixation tests return 200 | rotate at every privilege change; cookie-only tracking |
| MFA flag set but not enforced on one endpoint | `/me` with `"mfa": false` | model the session as states and check the state centrally (filter, dependency) |
| TOTP without replay protection | an observed code works twice within 90 s | remember the last used step per user |

## Real-world notes

- Large providers see credential stuffing as a constant background: login endpoints are rate
  limited per username, per IP, per ASN and per device fingerprint together, and suspicious
  successes get a step-up challenge instead of a block.
- `Retry-After` and 429 are better than silently slowing responses: clients and monitoring can see
  them, and they cost the server nothing. Alert on the rate of 429s and lockouts ([A09](../a09-security-logging-and-alerting-failures/)).
- Breached-password checks against a k-anonymity API send only the first 5 hex characters of the
  SHA-1 of the password; the lesson uses a local list to stay offline.
- NIST SP 800-63B-4 ([section 3.2.2](https://pages.nist.gov/800-63-4/sp800-63b.html)) caps
  *consecutive* failures at 100 per authenticator and then requires it to be disabled and bound again.
  A sliding window alone never reaches that point: it allows 10 wrong codes a day for ever. Add
  the hard cap once you have an account recovery process.
- SMS codes are phishable and SIM-swappable; TOTP is phishable too. Passkeys (WebAuthn) are
  origin-bound and are what NIST SP 800-63B-4 calls phishing-resistant.
- Spring Security and frameworks like it provide most of this (session rotation, cookie-only
  sessions, `DelegatingPasswordEncoder`); the per-username lockout, the dummy hash and the
  breached list are still yours to add.
