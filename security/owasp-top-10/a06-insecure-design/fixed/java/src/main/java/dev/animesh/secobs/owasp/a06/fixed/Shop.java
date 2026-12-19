// The fixed shop's rules, each one in a place that cannot be skipped: a type check, a constraint,
// or a conditional UPDATE whose WHERE clause is the business rule.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.fixed;

import java.time.Clock;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class Shop {
    static final Map<String, Long> CATALOG = Map.of("book", 1500L, "pen", 200L);
    static final Map<String, Integer> COUPONS = Map.of("WELCOME20", 20);
    static final int MAX_QUANTITY = 10;
    static final long DAILY_WITHDRAW_LIMIT = 5_000;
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

    public record Order(long id, String user, long total, String status) {}

    private final NamedParameterJdbcTemplate db;
    private final PayoutProvider payouts;
    private final Clock clock;

    public Shop(NamedParameterJdbcTemplate db, PayoutProvider payouts, Clock clock) {
        this.db = db;
        this.payouts = payouts;
        this.clock = clock;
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

    public long withdraw(String user, long amount) throws InterruptedException {
        if (amount <= 0) throw new ResponseStatusException(UNPROCESSABLE, "amount must be positive");
        long current = balance(user);
        var params = Map.<String, Object>of("amount", amount, "user", user,
                "day", LocalDate.now(clock).toString(), "limit", DAILY_WITHDRAW_LIMIT);
        if (db.update(RESERVE, params) != 1) {      // check and write in one statement: no window
            if (current < amount) throw new ResponseStatusException(HttpStatus.PAYMENT_REQUIRED, "insufficient funds");
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "daily limit reached");
        }
        try {
            payouts.pay(user, amount);              // the money is already reserved
        } catch (RuntimeException e) {
            db.update("UPDATE wallets SET balance = balance + :amount, withdrawn = withdrawn - :amount WHERE owner = :user", params);
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "payout failed, nothing was taken");
        }
        db.update("INSERT INTO payouts (owner, amount) VALUES (:user, :amount)", params);
        return balance(user);
    }

    public List<Long> payouts(String user) {
        return db.queryForList("SELECT amount FROM payouts WHERE owner = :u ORDER BY id", Map.of("u", user), Long.class);
    }
}
