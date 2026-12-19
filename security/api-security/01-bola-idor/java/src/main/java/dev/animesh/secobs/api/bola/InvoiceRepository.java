// Users, tokens and invoices in memory, with the vulnerable lookup (by id) and the fixed one
// (by id AND owner, one operation, "not yours" indistinguishable from "missing").
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.bola;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentSkipListMap;
import org.springframework.stereotype.Repository;

@Repository
public class InvoiceRepository {
    public record User(long id, String name, String role) {}

    public static final class Invoice {
        public final long id;
        public final String publicId;
        public final long ownerId;
        public final long amountCents;
        public volatile String status;

        Invoice(long id, long ownerId, long amountCents) {
            this.id = id;
            this.publicId = UUID.randomUUID().toString();
            this.ownerId = ownerId;
            this.amountCents = amountCents;
            this.status = "open";
        }

        public Map<String, Object> view() {
            return Map.of("id", id, "public_id", publicId, "owner_id", ownerId, "amount_cents", amountCents, "status", status);
        }
    }

    private final Map<String, User> users = Map.of("alice", new User(1, "alice", "customer"), "bob", new User(2, "bob", "customer"),
            "carol", new User(3, "carol", "support"));
    private final Map<String, User> tokens = new ConcurrentHashMap<>();
    private final Map<Long, Invoice> invoices = new ConcurrentSkipListMap<>();
    private final SecureRandom random = new SecureRandom();

    public InvoiceRepository() {
        for (int i = 0; i < 30; i++) {
            invoices.put(1001L + i, new Invoice(1001L + i, 1 + i % 2, 1000L * (i + 1)));
        }
    }

    /** Lab login without a password: the lesson is authorization. */
    public Optional<String> login(String name) {
        User u = users.get(name);
        if (u == null) {
            return Optional.empty();
        }
        byte[] b = new byte[24];
        random.nextBytes(b);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        tokens.put(token, u);
        return Optional.of(token);
    }

    public Optional<User> userFor(String token) {
        return Optional.ofNullable(tokens.get(token));
    }

    // ------------------------------------------------------------ vulnerable
    public Optional<Invoice> byId(long id) {
        return Optional.ofNullable(invoices.get(id));
    }

    public Optional<Invoice> byPublicId(String publicId) {
        return invoices.values().stream().filter(i -> i.publicId.equals(publicId)).findFirst();
    }

    public List<Invoice> ownedBy(long ownerId) {
        return invoices.values().stream().filter(i -> i.ownerId == ownerId).toList();
    }

    // ------------------------------------------------------------ fixed
    public Optional<Invoice> forUser(User user, long id) {
        if ("support".equals(user.role())) {
            return byId(id);
        }
        return byId(id).filter(i -> i.ownerId == user.id());
    }

    /** Writes are owner-only, support included: reading and changing are different permissions. */
    public Optional<Invoice> writableBy(User user, long id) {
        return byId(id).filter(i -> i.ownerId == user.id());
    }
}
