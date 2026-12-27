# Threat model: the shop's money paths

Author: Animesh Kumar Dubey

A lightweight threat model for the shop in this lesson, done the way a team would do it in a
one-hour design review: draw the money paths, list who can call them, then write one **abuse
case** per business rule ("as an attacker I want to...") next to the control that stops it and
the test that proves the control. Insecure design is a missing row in this table; no scanner
finds it, because the code does exactly what it was written to do.

## Assets and actors

| Asset | Where it lives | Who can touch it |
|---|---|---|
| Wallet balance (cents) | `wallets.balance` | the owner, through `/orders/{id}/pay` and `/wallet/withdraw` |
| Coupon budget | `redemptions` | any customer, through `/orders` |
| Stock in the warehouse | an order with `status = shipped` | the ship step, through `/orders/{id}/ship` |
| Payouts to banks | the payout provider | `/wallet/withdraw` |

Actors: a customer with a valid account (the attacker is a customer: no stolen credentials are
needed for any row below), a script that sends many requests at once.

## Abuse cases, controls and tests

| # | Abuse case | STRIDE | Vulnerable result | Control in `fixed/` | Proven by |
|---|---|---|---|---|---|
| 1 | Order a negative quantity, pay, get credited | Tampering | +75.00 per order | `quantity: int = Field(ge=1, le=10)`; `CHECK (total > 0)` | `test_quantity_outside_1_to_10_is_rejected_by_fixed` |
| 1b | Withdraw a negative amount | Tampering | +500.00 deposit | `amount: int = Field(gt=0, ...)`; `CHECK (balance >= 0)` | `test_negative_withdrawal_is_rejected_by_fixed` |
| 2 | Reuse a single-use coupon | Elevation (of a discount) | 20% off every order | `PRIMARY KEY (owner, coupon)` in the same transaction as the order | `test_coupon_works_once_per_user_on_fixed` |
| 3 | Send 10 withdrawals at once | Tampering / Repudiation | 400.00 paid from a 100.00 wallet | one conditional `UPDATE ... WHERE balance >= :amount` | `test_ten_concurrent_withdrawals_*`, JUnit over real HTTP |
| 4 | Empty a wallet in one go with a stolen session | Elevation | no ceiling | 5,000 cents per day in the same `WHERE` clause | `test_daily_limit_resets_the_next_day_on_fixed` |
| 5 | Ship an order that was never paid | Tampering | goods leave, 0 paid | `UPDATE orders SET status = 'shipped' WHERE status = 'paid'` | `test_order_is_a_state_machine_on_fixed` |
| 6 | Make the payout fail after the debit | Denial of service (of the owner's money) | n/a (vulnerable debits after) | reserve, pay, refund once when the bank refuses | `test_refused_payout_puts_the_money_back_on_fixed` |
| 7 | Withdraw while the bank answers too late, get the refund **and** the payout, repeat | Tampering / Repudiation | not tested (the debit comes after the payout, so a lost answer leaves the wallet full) | a timeout is not a refusal: the payout stays `pending`, the money held, and the bank is asked again with the same reference | `test_payout_that_times_out_after_the_bank_paid_is_not_refunded_on_fixed`, `test_three_settlers_at_once_refund_or_pay_only_once_on_fixed` |

## Questions this review asks of every new endpoint

1. What is the smallest and the largest value each number can take, and who enforces it?
2. What happens if this request arrives 10 times in the same millisecond? (Read, then write is a race.)
3. Which state must the object be in before this call, and is that a `WHERE` clause or an `if`?
4. What is the most money (or stock, or messages) one account can move in a day?
5. If the downstream call fails after we changed our data, what puts it back?
6. If the downstream call times out, how do we find out what really happened before we put anything back?
