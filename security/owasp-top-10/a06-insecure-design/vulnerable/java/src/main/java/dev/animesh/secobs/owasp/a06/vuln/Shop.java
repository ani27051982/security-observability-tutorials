// The vulnerable shop's state and rules: what the user stories say, nothing more.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.vuln;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
public class Shop {
    static final Map<String, Long> CATALOG = Map.of("book", 1500L, "pen", 200L);
    static final Map<String, Integer> COUPONS = Map.of("WELCOME20", 20);
    static final long START_BALANCE = 10_000;

    public record Order(long id, String user, long total, String status) {}
    record Payout(String user, long amount) {}

    private final Map<String, Long> wallets = new ConcurrentHashMap<>();
    private final Map<Long, Order> orders = new ConcurrentHashMap<>();
    private final List<Payout> payouts = new CopyOnWriteArrayList<>();
    private final AtomicLong ids = new AtomicLong();
    private final long payoutDelayMs;

    public Shop(@Value("${shop.payout-delay-ms:20}") long payoutDelayMs) {
        this.payoutDelayMs = payoutDelayMs;
        reset();
    }

    public final void reset() {
        wallets.clear();
        wallets.put("alice", START_BALANCE);
        wallets.put("bob", START_BALANCE);
        orders.clear();
        payouts.clear();
        ids.set(0);
    }

    public long balance(String user) {
        Long b = wallets.get(user);
        if (b == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown user");
        return b;
    }

    public Order createOrder(String user, String sku, int quantity, String coupon) {
        balance(user);
        Long price = CATALOG.get(sku);
        if (price == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown sku");
        long total = price * quantity;                         // quantity -5 gives a negative total
        if (coupon != null) {
            Integer pct = COUPONS.get(coupon);
            if (pct == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unknown coupon");
            total -= total * pct / 100;                        // checked, never recorded as used
        }
        long id = ids.incrementAndGet();
        Order o = new Order(id, user, total, "created");
        orders.put(id, o);
        return o;
    }

    Order order(long id) {
        Order o = orders.get(id);
        if (o == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown order");
        return o;
    }

    public Order pay(long id) {
        Order o = order(id);
        if (balance(o.user()) < o.total()) throw new ResponseStatusException(HttpStatus.PAYMENT_REQUIRED, "insufficient funds");
        wallets.merge(o.user(), -o.total(), Long::sum);        // a negative total credits the wallet
        return put(new Order(id, o.user(), o.total(), "paid"));
    }

    public Order ship(long id) {
        Order o = order(id);                                   // no look at whether it was paid
        return put(new Order(id, o.user(), o.total(), "shipped"));
    }

    private Order put(Order o) {
        orders.put(o.id(), o);
        return o;
    }

    public long withdraw(String user, long amount) throws InterruptedException {
        long balance = balance(user);                          // 1. read
        if (balance < amount) throw new ResponseStatusException(HttpStatus.PAYMENT_REQUIRED, "insufficient funds");
        Thread.sleep(payoutDelayMs);                           // 3. the bank transfer; other threads read the same balance
        payouts.add(new Payout(user, amount));
        wallets.put(user, balance - amount);                   // 4. write a value computed from a stale read
        return wallets.get(user);
    }

    public List<Long> payouts(String user) {
        return payouts.stream().filter(p -> p.user().equals(user)).map(Payout::amount).toList();
    }
}
