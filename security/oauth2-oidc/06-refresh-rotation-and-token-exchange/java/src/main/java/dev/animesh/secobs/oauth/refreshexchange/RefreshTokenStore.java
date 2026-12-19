// Lesson 06 (Java): refresh-token rotation with families and reuse detection; only SHA-256 hashes stored.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.refreshexchange;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class RefreshTokenStore {
    /** RFC 6749 invalid_grant; the message is the error_description. */
    public static class InvalidGrant extends RuntimeException {
        public InvalidGrant(String message) {
            super(message);
        }
    }

    public static final class ReuseDetected extends InvalidGrant {
        public ReuseDetected() {
            super("refresh token reused: every token of this login is revoked");
        }
    }

    public record Grant(String family, String sub, String clientId, String scope) {
    }

    private static final class Record {
        final Grant grant;
        final Instant created;
        volatile boolean used;

        Record(Grant grant, Instant created) {
            this.grant = grant;
            this.created = created;
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private final Map<String, Record> records = new ConcurrentHashMap<>();
    private final Map<String, Instant> familyCreated = new ConcurrentHashMap<>();
    private final Map<String, Boolean> revoked = new ConcurrentHashMap<>();
    private final Clock clock;
    private final Duration idle;
    private final Duration absolute;

    public RefreshTokenStore(Clock clock, Duration idle, Duration absolute) {
        this.clock = clock;
        this.idle = idle;
        this.absolute = absolute;
    }

    static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private String newToken(Grant grant) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        records.put(hash(token), new Record(grant, clock.instant()));
        return token;
    }

    public String issue(String sub, String clientId, String scope) {
        byte[] id = new byte[8];
        RANDOM.nextBytes(id);
        String family = HexFormat.of().formatHex(id);
        familyCreated.put(family, clock.instant());
        return newToken(new Grant(family, sub, clientId, scope));
    }

    public boolean storesOnlyHashes(String token) {
        return !records.containsKey(token) && records.containsKey(hash(token));
    }

    /** Spends {@code token}; returns the successor. Synchronized: two concurrent uses are one reuse. */
    public synchronized Map.Entry<String, Grant> rotate(String token, String clientId) {
        Record rec = records.get(hash(token));
        if (rec == null) {
            throw new InvalidGrant("unknown refresh token");
        }
        Grant g = rec.grant;
        if (!g.clientId().equals(clientId)) {
            throw new InvalidGrant("refresh token was issued to another client");
        }
        if (revoked.containsKey(g.family())) {
            throw new InvalidGrant("refresh token revoked");
        }
        if (rec.used) {
            revoked.put(g.family(), true);
            throw new ReuseDetected();
        }
        Instant now = clock.instant();
        if (now.isAfter(rec.created.plus(idle))) {
            throw new InvalidGrant("refresh token expired (idle)");
        }
        if (now.isAfter(familyCreated.get(g.family()).plus(absolute))) {
            throw new InvalidGrant("refresh token expired (absolute lifetime of the login)");
        }
        rec.used = true;
        return Map.entry(newToken(g), g);
    }
}
