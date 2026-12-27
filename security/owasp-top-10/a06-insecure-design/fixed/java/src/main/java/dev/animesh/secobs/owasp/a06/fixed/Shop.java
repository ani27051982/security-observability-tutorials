// The fixed shop's rules, each one in a place that cannot be skipped: a type check, a constraint,
// or a conditional UPDATE whose WHERE clause is the business rule.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.fixed;

import java.time.Clock;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
public class Shop {
    static final Map<String, Long> CATALOG = Map.of("book", 1500L, "pen", 200L);
    static final Map<String, Integer> COUPONS = Map.of("WELCOME20", 20);
    static final int MAX_QUANTITY = 10;
    static final long DAILY_WITHDRAW_LIMIT = 5_000;
    static final long ASK_AGAIN_AFTER = 30;             // seconds: longer than one bank call can take
    static final long ASK_AGAIN_UNTIL = 23 * 3600;      // banks forget a reference (Stripe: after 24 h at the earliest)
    static final HttpStatusCode UNPROCESSABLE = HttpStatusCode.valueOf(422);

    /** Checks the balance and the daily limit and writes the new values in one statement. */
    static final String RESERVE = """
            UPDATE wallets
               SET balance = balance - :amount,
                   withdrawn = CASE WHEN limit_day = :day THEN withdrawn + :amount ELSE :amount END,
                   limit_day = :day
             WHERE owner = :user
               AND balance >= :amount
               AND (CASE WHEN limit_day = :day THEN withdrawn ELSE 0 END) + :amount <= :limit""";

    /** Gives a refused payout back; the allowance too, unless the wallet is already counting a later day. */
    static final String REFUND = """
            UPDATE wallets
               SET balance = balance + :amount,
                   withdrawn = CASE WHEN limit_day = :day THEN withdrawn - :amount ELSE withdrawn END
             WHERE owner = :user""";

    public record Order(long id, String user, long total, String status) {}
    public record Withdrawal(String user, long balance, String payout) {}
    private record Payout(String ref, String user, long amount, String day) {}

    private static final Logger LOG = LoggerFactory.getLogger(Shop.class);
    private final NamedParameterJdbcTemplate db;
    private final PayoutProvider payouts;
    private final Clock clock;
    private final TransactionTemplate tx;

    public Shop(NamedParameterJdbcTemplate db, PayoutProvider payouts, Clock clock, TransactionTemplate tx) {
        this.db = db;
        this.payouts = payouts;
        this.clock = clock;
        this.tx = tx;
    }

    public long balance(String user) {
        try {
            return db.queryForObject("SELECT balance FROM wallets WHERE owner = :u", Map.of("u", user), Long.class);
        } catch (EmptyResultDataAccessException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown user");
        }
    }

    public Order order(long id) {
        List<Order> rows = db.query("SELECT * FROM orders WHERE id = :id", Map.of("id", id),
                (rs, i) -> new Order(rs.getLong("id"), rs.getString("owner"), rs.getLong("total"), rs.getString("status")));
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown order");
        return rows.getFirst();
    }

    @Transactional
    public Order createOrder(String user, String sku, int quantity, String coupon) {
        if (quantity < 1 || quantity > MAX_QUANTITY) throw new ResponseStatusException(UNPROCESSABLE, "quantity must be 1..10");
        balance(user);
        Long price = CATALOG.get(sku);
        if (price == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown sku");
        if (coupon != null && !COUPONS.containsKey(coupon)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unknown coupon");
        long total = price * quantity;
        if (coupon != null) total -= total * COUPONS.get(coupon) / 100;
        var keys = new GeneratedKeyHolder();
        db.update("INSERT INTO orders (owner, total, status) VALUES (:u, :t, 'created')",
                new MapSqlParameterSource(Map.of("u", user, "t", total)), keys, new String[] {"id"});
        long id = keys.getKey().longValue();
        if (coupon != null) {
            try {
                db.update("INSERT INTO redemptions VALUES (:u, :c, :o)", Map.of("u", user, "c", coupon, "o", id));
            } catch (DuplicateKeyException e) {     // a RuntimeException: the order insert rolls back too
                throw new ResponseStatusException(HttpStatus.CONFLICT, "coupon already used");
            }
        }
        return order(id);
    }

    private void transition(long id, String from, String to) {
        int rows = db.update("UPDATE orders SET status = :to WHERE id = :id AND status = :from",
                Map.of("to", to, "id", id, "from", from));
        if (rows != 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "order is " + order(id).status() + ", expected " + from);
        }
    }

    @Transactional
    public Order pay(long id) {
        Order o = order(id);
        transition(id, "created", "paid");
        int debited = db.update("UPDATE wallets SET balance = balance - :t WHERE owner = :u AND balance >= :t",
                Map.of("t", o.total(), "u", o.user()));
        if (debited != 1) throw new ResponseStatusException(HttpStatus.PAYMENT_REQUIRED, "insufficient funds");
        return order(id);
    }

    @Transactional
    public Order ship(long id) {
        order(id);
        transition(id, "paid", "shipped");
        return order(id);
    }

    /** Holds the money and writes down the payout in one transaction, so a crash after it loses neither. */
    public Withdrawal withdraw(String user, long amount) throws InterruptedException {
        if (amount <= 0) throw new ResponseStatusException(UNPROCESSABLE, "amount must be positive");
        balance(user);                                  // 404 for an unknown user
        Payout p = new Payout(UUID.randomUUID().toString(), user, amount, LocalDate.now(clock).toString());
        tx.executeWithoutResult(t -> {
            var params = Map.of("amount", amount, "user", user, "day", p.day(), "limit", DAILY_WITHDRAW_LIMIT);
            if (db.update(RESERVE, params) != 1) {      // check and write in one statement: no window
                if (balance(user) < amount) throw new ResponseStatusException(HttpStatus.PAYMENT_REQUIRED, "insufficient funds");
                throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "daily limit reached");
            }
            db.update("INSERT INTO payouts (ref, owner, amount, limit_day, created, status) "
                    + "VALUES (:ref, :user, :amount, :day, :created, 'pending')",
                    Map.of("ref", p.ref(), "user", user, "amount", amount, "day", p.day(), "created", clock.instant().getEpochSecond()));
        });
        String outcome = settle(p);
        if (outcome.equals("refused")) throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "payout refused, nothing was taken");
        return new Withdrawal(user, balance(user), outcome);
    }

    /** Asks the bank to pay this reference and records its answer. Safe to repeat and to run twice at once. */
    private String settle(Payout p) throws InterruptedException {
        try {
            payouts.pay(p.ref(), p.user(), p.amount());
            answered(p, "paid");
        } catch (PayoutProvider.PayoutRefused e) {
            tx.executeWithoutResult(t -> {              // whoever moves the row out of 'pending' refunds: once
                if (answered(p, "refused")) db.update(REFUND, Map.of("amount", p.amount(), "user", p.user(), "day", p.day()));
            });
        } catch (RuntimeException e) {                  // a timeout, a reset, a 500: the bank may have paid
            LOG.warn("payout {} of {} is still pending: {}", p.ref(), p.amount(), e.toString());
        }
        return db.queryForObject("SELECT status FROM payouts WHERE ref = :ref", Map.of("ref", p.ref()), String.class);
    }

    private boolean answered(Payout p, String status) {
        return db.update("UPDATE payouts SET status = :s WHERE ref = :ref AND status = 'pending'",
                Map.of("s", status, "ref", p.ref())) == 1;
    }

    /** Asks again about every payout without an answer, also one whose process died before the call. */
    @Scheduled(fixedDelayString = "${shop.settle-every-ms:30000}")
    public void settlePending() throws InterruptedException {
        long now = clock.instant().getEpochSecond();
        List<Payout> open = db.query("SELECT * FROM payouts WHERE status = 'pending' AND created BETWEEN :oldest AND :newest ORDER BY id",
                Map.of("oldest", now - ASK_AGAIN_UNTIL, "newest", now - ASK_AGAIN_AFTER),
                (rs, i) -> new Payout(rs.getString("ref"), rs.getString("owner"), rs.getLong("amount"), rs.getString("limit_day")));
        for (Payout p : open) settle(p);
    }

    public List<Long> payouts(String user, String status) {
        return db.queryForList("SELECT amount FROM payouts WHERE owner = :u AND status = :s ORDER BY id",
                Map.of("u", user, "s", status), Long.class);
    }
}
