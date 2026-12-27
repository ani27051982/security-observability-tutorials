# A06 Insecure Design: five business-logic attacks on a shop, and the design that stops them

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, SQLite) and Java 21 (Spring Boot 4.2.1, JdbcTemplate, H2). The same
> shop is built twice: `vulnerable/` follows the user stories and nothing else, `fixed/` puts every
> business rule in a request type, a database constraint or a conditional `UPDATE`. Run `make test`
> from this folder (Python), `make java` for the JUnit tests.

Part of [OWASP Top 10:2025](../README.md). Next: [A07 Authentication Failures](../a07-authentication-failures/).
Related in engineering-tutorials: [payment-system](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/payment-system)
(ledgers and double-entry), [idempotency-keys](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/idempotency-keys)
(retries without double charges), [saga](https://github.com/ani27051982/engineering-tutorials/tree/main/system-design/patterns/saga)
(compensation when a later step fails).

![The attacker's five abuse cases hit the vulnerable shop's handlers directly; in the fixed shop each one stops at a request type, a conditional UPDATE or a compare-and-set transition backed by database constraints, and a payout keeps one reference until the bank answers](docs/architecture.png)

*Rendered from [docs/architecture.yaml](docs/architecture.yaml) by `tools/render_diagrams.py`. The
threat model behind it, one abuse case per row, is [docs/threat-model.md](docs/threat-model.md).*

```mermaid
flowchart LR
  A[Attacker: one script] -->|quantity -5| V1[vulnerable: any int]
  A -->|10 withdrawals at once| V2[vulnerable: read, await payout, write]
  A -->|ship order 7| V3[vulnerable: no state check]
  A -->|same requests| F1[fixed: Field ge=1 le=10 -> 422]
  A --> F2["fixed: UPDATE ... WHERE balance >= :a AND day total <= 5000"]
  A --> F3["fixed: UPDATE orders ... WHERE status = 'paid' -> 409"]
  F1 --> DB[(CHECK balance >= 0<br/>PK owner, coupon)]
  F2 --> DB
  F3 --> DB
  F2 -->|held, status pending| P["fixed: pay(ref, user, amount)<br/>refund only if refused"]
  P -->|same ref until it answers| Bank[Bank]
  P --> DB
```

## The problem

Insecure design is the category where the code has no bug: it does exactly what the ticket said.
"Customers can order books", "a coupon gives 20% off, once per customer", "customers can withdraw
their balance". Nobody wrote "and the quantity is at least 1", "and two withdrawals at the same
time must not both see 100.00", "and an order must be paid before it ships". A scanner cannot find
the missing sentence, and a code review of the diff will not either, because there is nothing wrong
in the diff. Measured on this lesson's vulnerable shop, starting with 100.00 in each wallet:

| Attack | Requests | Vulnerable result | Fixed result |
|---|---|---|---|
| Order 5 books with `quantity: -5`, then pay | 2 | wallet **+75.00** (17,500 cents) | 422, wallet unchanged |
| Withdraw `amount: -50000` | 1 | wallet **+500.00** | 422 |
| Coupon `WELCOME20` on 3 orders | 3 | 3 x 20% off | 201, 409, 409 |
| 10 concurrent withdrawals of 40.00 | 10 | **400.00 paid out** from a 100.00 wallet, wallet still shows 60.00 | 1 accepted, 9 x 429, 40.00 paid |
| 3 withdrawals of 30.00 | 3 | all accepted, wallet 10.00 | 1 accepted, then 429 (daily limit 50.00) |
| Ship an unpaid order | 2 | shipped, 0 paid | 409 `order is created, expected paid` |

All six rows are recorded in [tests/regression/golden/attack_matrix.json](tests/regression/golden/attack_matrix.json).
The race row is the expensive one: in production it is the gift-card, loyalty-points and
withdrawal bug that shows up in bug-bounty reports as "race condition, 4-figure payout", and it is
invisible in single-threaded tests.

## When to use it and when not to

**Use these patterns** whenever a request moves money, stock, quota or a workflow forward: wallets,
coupons, gift cards, votes, invites, rate-limited resources, approval flows. The threat model in
[docs/threat-model.md](docs/threat-model.md) takes an hour for a feature like this one.

**Do not** reach for locks in application memory when you run more than one instance (the
`asyncio` event loop and `synchronized` both stop at the process boundary); the database `WHERE`
clause is the one place every instance agrees on. And do not model a workflow with a dozen
boolean columns (`is_paid`, `is_shipped`): one `status` column and compare-and-set transitions
are both simpler and impossible to put in a contradictory state.

## Requirements

Functional (checked by the tests, Python and Java):

- `POST /orders` accepts `quantity` 1..10 and rejects anything else with 422; unknown fields are rejected.
- A coupon can be redeemed once per user; the second order with it returns 409 and leaves no order behind.
- `POST /wallet/withdraw` accepts `amount > 0`; under any concurrency the total paid out never
  exceeds the balance, and never exceeds 5,000 cents per user per UTC day.
- A payout the bank refuses returns 502 and restores both the balance and the daily allowance, once.
- A payout without an answer (timeout, reset, crash) returns 202 with `"payout": "pending"`; the money stays
  held and the bank is asked again with the same reference until it says paid or refused.
- Orders move `created -> paid -> shipped` only; any other transition is 409 and changes nothing.

Non-functional:

- The vulnerable app binds to 127.0.0.1 and is started only by tests.
- The fix holds across processes: every rule is enforced by the database, not by an in-memory lock.
- Python line coverage of the lesson 100%, Java above the 90% gate on both modules.

## How it works

### 1. Types that say what the business says

```python
# vulnerable/python/owasp_a06_vuln/app.py
class OrderIn(BaseModel):
    quantity: int                         # -5 is an int

# fixed/python/owasp_a06_fixed/app.py
class OrderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")   # {"discount_percent": 100} is a 422, not ignored
    quantity: int = Field(ge=1, le=MAX_QUANTITY)
```

```java
// fixed/java/.../Shop.java
if (quantity < 1 || quantity > MAX_QUANTITY) throw new ResponseStatusException(UNPROCESSABLE, "quantity must be 1..10");
// application.properties: spring.jackson.deserialization.fail-on-unknown-properties=true
```

The database repeats the rule as a constraint (`CHECK (total > 0)`, `CHECK (balance >= 0)`), so a
future endpoint that forgets the type still cannot write a negative balance:
`test_database_refuses_a_negative_balance_even_if_code_forgets` runs a raw `UPDATE` and gets
`CHECK constraint failed`.

### 2. Check-then-act is one statement

The vulnerable withdrawal reads, checks, **awaits the bank**, then writes a value computed from
the stale read:

```python
balance = wallet(body.user)                  # 1. read: all 10 requests read 10,000
if balance < body.amount: raise ...          # 2. check: all 10 pass
await pay_out(body.user, body.amount)        # 3. the event loop runs the other 9 here
shop.wallets[body.user] = balance - body.amount   # 4. each writes 6,000
```

In Java the window is `Thread.sleep(payoutDelayMs)` on a Tomcat worker thread; the JUnit test sends
10 requests through `java.net.http.HttpClient` released by a `CountDownLatch` and gets 10 x 200.
The fix merges the check and the write, and adds the daily limit to the same `WHERE`:

```sql
UPDATE wallets
   SET balance = balance - :amount,
       withdrawn = CASE WHEN limit_day = :day THEN withdrawn + :amount ELSE :amount END,
       limit_day = :day
 WHERE owner = :user
   AND balance >= :amount
   AND (CASE WHEN limit_day = :day THEN withdrawn ELSE 0 END) + :amount <= :limit
```

`rowcount` is 1 (reserved) or 0 (refused). The database serialises writers on the row, so ten
requests produce exactly one success whether they come from one process or fifty. The payout runs
**after** the reservation, which leads to the next question: what if it goes wrong?

### 3. A timeout is not a refusal

If the bank call throws, it is tempting to put the money back. That is only right when the bank said
no. After a timeout the bank may have paid and only the answer got lost. A version of this shop that
refunded on every exception paid 5,000 cents four times in a row out of a wallet that still showed
10,000 at the end, and the refund gave the daily allowance back too, so the limit did not help. So
there are three answers, not two:

```python
try:
    await send_payout(ref, user, amount)     # the bank pays one ref at most once
except PayoutRefused:                        # a definite no: refund, in one transaction with the status
    ...  # UPDATE payouts SET status = 'refused' WHERE ref = ? AND status = 'pending' -> rowcount 1? refund
except Exception as e:                       # a timeout, a reset, a 500: the money stays held
    log.warning("payout %s of %d is still pending: %r", ref, amount, e)
else:
    ...  # UPDATE payouts SET status = 'paid' WHERE ref = ? AND status = 'pending'
```

`ref` is a UUID stored in the `payouts` row, and that row is written in the same transaction as the
hold, before the bank hears anything. A process that dies between the two leaves a `pending` row, not
a hole in the wallet. Every 30 seconds `settle_pending` (Java: `@Scheduled settlePending`) asks the
bank again about each pending row with the **same** reference, so a payout that did go through is
confirmed and not repeated. Several instances may do this at once: only the one whose `UPDATE` moves
the row out of `pending` refunds. It leaves rows younger than 30 s alone (the first call may still be
running) and rows older than 23 h too: banks forget references (Stripe removes idempotency keys after
at least 24 hours), and after that the same reference would pay again. Those need a person who looks
at the bank statement.

### 4. A coupon redemption is a row

```sql
CREATE TABLE redemptions (owner TEXT NOT NULL, coupon TEXT NOT NULL, order_id INTEGER NOT NULL,
                          PRIMARY KEY (owner, coupon));
```

The order insert and the redemption insert are one transaction (`BEGIN IMMEDIATE` in Python,
`@Transactional` in Java). The second redemption violates the key, the transaction rolls back,
and the test checks that the orders table still has exactly one row.

### 5. The workflow is a state machine

```python
def transition(order_id: int, src: str, dst: str) -> None:
    if db.execute("UPDATE orders SET status = ? WHERE id = ? AND status = ?", (dst, order_id, src)).rowcount != 1:
        raise HTTPException(409, f"order is {order_row(order_id)['status']}, expected {src}")
```

Ship is `paid -> shipped`, pay is `created -> paid` plus the debit in the same transaction. Ship
before pay, pay twice and ship twice all update zero rows. When the debit fails (insufficient
funds) the rollback also undoes the status change, so the order is still `created`.

## Run it

```bash
make test                 # Python unit, regression and integration tests
make unit                 # in-process exploit tests (about 1 s)
make regression           # the attack matrix against golden/attack_matrix.json
make integration          # both shops under uvicorn, real sockets, 10 client threads
make java                 # JUnit: MockMvc plus a real-HTTP race test, JaCoCo 90% gate
make run-vulnerable       # http://127.0.0.1:8606, then try the attacks with curl
make run-fixed
```

```bash
for i in $(seq 10); do curl -s -XPOST localhost:8606/wallet/withdraw -H 'content-type: application/json' \
  -d '{"user":"bob","amount":4000}' & done; wait; curl -s localhost:8606/payouts/bob
```

## What the tests prove

| Test file | Level | Proves |
|---|---|---|
| `tests/unit/test_a06_insecure_design_unit.py` | unit | each of the 5 attacks succeeds on vulnerable/ and is refused by fixed/; the 10-way race in-process (`asyncio.gather`); daily limit and its reset with an injected clock; a refused payout is refunded once, a timed-out one is held and asked again with the same reference, also with three settlers at once, after a crash before the call, and across midnight; constraints refuse a raw bad write; a number too long for its database column is a 422, not a 500 |
| `tests/regression/test_a06_attack_matrix_regression.py` | regression | the outcome table above, status codes and balances, matches `golden/attack_matrix.json` |
| `tests/integration/test_a06_race_over_http_integration.py` | integration | the race over real HTTP to uvicorn with 10 threads behind a barrier: 10 accepted / 40,000 paid vs 1 / 4,000; ship-unpaid 200 vs 409 |
| `vulnerable/java/.../ShopExploitTest.java` | JUnit | the same attacks on Spring MVC, including the race over real HTTP on Tomcat threads |
| `fixed/java/.../ShopDefenceTest.java`, `PayoutFailureTest.java` | JUnit | the same defences with H2: 422/409/429, one payout out of 10 concurrent, rollback; the same payout answers, with three settler threads behind a barrier |

## Failure modes

| What breaks in production | How this lesson shows it | Fix |
|---|---|---|
| Lock in application memory, app scaled to 3 pods | an `asyncio.Lock` or `synchronized` would pass every test here and fail in production | keep the rule in the `WHERE` clause (this lesson) or `SELECT ... FOR UPDATE` |
| Read-modify-write via ORM (`acct.balance -= x; save()`) | identical to the vulnerable handler: the ORM writes the stale value | `update(...).where(balance >= x)` or optimistic locking with a version column |
| Compensation forgotten on a later failure | `test_refused_payout_puts_the_money_back_on_fixed` | reserve, act, compensate when the answer is a definite no |
| Refund after a timeout, though the bank paid | `test_payout_that_times_out_after_the_bank_paid_is_not_refunded_on_fixed` | keep the money held, ask again with the same reference |
| Process dies between the hold and the bank call | `test_crash_between_hold_and_payout_is_settled_later_on_fixed` | write the `pending` payout in the same transaction as the hold |
| Bank down for a day, references forgotten | `test_payout_older_than_the_banks_memory_is_left_to_a_person_on_fixed` | stop retrying before the key expires, alert on old `pending` rows |
| Coupon checked in one request, recorded in another | the vulnerable flow (nothing recorded at all) | the redemption row in the same transaction as the order |
| Booleans for workflow state | contradictory rows (`is_paid = false, is_shipped = true`) | one status column and compare-and-set transitions |
| Limits per request but not per day | a stolen session drains 100% in one minute | a per-account velocity limit (`withdrawn` per `limit_day`) |

## Real-world notes

- Race conditions in business logic are the most rewarded A06 bugs; tools such as Burp's
  "single-packet attack" send 20-30 requests that arrive within about 1 ms, so "it is unlikely two
  requests come at once" is not a defence. The integration test does the same with a thread barrier.
- Payment systems keep a **ledger** (append-only entries) rather than a mutable balance; the balance
  is a sum or a cached projection. The conditional `UPDATE` here is the minimal version of the same
  idea, and it is what most wallets, quotas and inventory counters actually use.
- `SERIALIZABLE` isolation also prevents the race, at the cost of retries on serialization failures;
  teams usually prefer the explicit conditional write for hot rows and keep `READ COMMITTED`.
- Abuse cases belong in the design review and the test suite, next to the user stories. A useful
  rule: every endpoint that moves value gets one concurrency test and one negative-number test.
- Limits are product decisions (5,000 cents a day here). Put them in configuration with an owner,
  and alert when a customer hits them repeatedly: that is a fraud signal (see [A09](../a09-security-logging-and-alerting-failures/)).
