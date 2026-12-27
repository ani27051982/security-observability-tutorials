// Rotating, single-use, opaque refresh tokens; reuse of a used one revokes the whole family.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

public class RefreshTokens {
    public static class InvalidRefresh extends Exception {
        InvalidRefresh(String msg) {
            super(msg);
        }
    }

    public static final class ReuseDetected extends InvalidRefresh {
        ReuseDetected(String msg) {
            super(msg);
        }
    }

    public record Rotated(String sub, String refreshToken) {}

    private static final class Entry {
        final String sub;
        final String family;
        final long exp;
        boolean used;

        Entry(String sub, String family, long exp) {
            this.sub = sub;
            this.family = family;
            this.exp = exp;
        }
    }

    private final SecureRandom random = new SecureRandom();
    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final Set<String> revokedFamilies = ConcurrentHashMap.newKeySet();
    private final LongSupplier clock;
    private final long ttl;

    public RefreshTokens(LongSupplier clock, long ttl) {
        this.clock = clock;
        this.ttl = ttl;
    }

    static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private String randomToken(int bytes) {
        byte[] b = new byte[bytes];
        random.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private String create(String sub, String family) {
        String token = randomToken(32);
        entries.put(hash(token), new Entry(sub, family, clock.getAsLong() + ttl));
        return token;
    }

    public String issue(String sub) {
        return create(sub, randomToken(8));
    }

    public synchronized Rotated rotate(String token) throws InvalidRefresh {
        check(token);
        Entry e = entries.get(hash(token));
        if (e.used) {
            revokedFamilies.add(e.family);
            throw new ReuseDetected("refresh token reused: family revoked");
        }
        e.used = true;
        return new Rotated(e.sub, create(e.sub, e.family));
    }

    /** Throws unless the token is known, not expired and its family is alive. */
    public void check(String token) throws InvalidRefresh {
        Entry e = entries.get(hash(token));
        if (e == null || revokedFamilies.contains(e.family) || e.exp <= clock.getAsLong()) {
            throw new InvalidRefresh("unknown, expired or revoked refresh token");
        }
    }

    /** Log out one device: end the family this token belongs to. False for a token we do not know. */
    public boolean revoke(String token) {
        Entry e = entries.get(hash(token));
        if (e == null) {
            return false;
        }
        revokedFamilies.add(e.family);
        return true;
    }

    public int revokeUser(String sub) {
        Set<String> families = ConcurrentHashMap.newKeySet();
        entries.values().stream().filter(e -> e.sub.equals(sub)).forEach(e -> families.add(e.family));
        revokedFamilies.addAll(families);
        return families.size();
    }
}
