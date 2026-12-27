// Verify tokens against an issuer's JWKS: cache it, refetch on an unknown kid, rate limit refetches.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

public class JwksVerifier {
    public static class InvalidTokenException extends Exception {
        public InvalidTokenException(String msg) {
            super(msg);
        }
    }

    public static final class UnknownKeyException extends InvalidTokenException {
        UnknownKeyException(String kid) {
            super("no key " + kid + " in the issuer's JWKS");
        }
    }

    /** The JWKS cannot be fetched and no fresh copy is cached: we cannot tell if the token is good. */
    public static final class KeysUnavailableException extends RuntimeException {
        KeysUnavailableException() {
            super("the issuer's JWKS cannot be fetched");
        }
    }

    private static final Set<String> ALLOWED = Set.of("RS256", "ES256", "EdDSA");
    private final Supplier<JWKSet> fetch;
    private final String issuer;
    private final String audience;
    private final LongSupplier clock;
    private final long cacheTtl;
    private final long minRefetchInterval;
    private final long leeway;
    private volatile Map<String, JWK> keys = Map.of();
    private volatile Long fetchedAt;
    private Long failedAt;
    private int fetches;

    public JwksVerifier(Supplier<JWKSet> fetch, String issuer, String audience, LongSupplier clock, long cacheTtl,
                        long minRefetchInterval, long leeway) {
        this.fetch = fetch;
        this.issuer = issuer;
        this.audience = audience;
        this.clock = clock;
        this.cacheTtl = cacheTtl;
        this.minRefetchInterval = minRefetchInterval;
        this.leeway = leeway;
    }

    public synchronized int fetches() {
        return fetches;
    }

    private void refresh() {
        Map<String, JWK> fresh = new HashMap<>();
        for (JWK k : fetch.get().getKeys()) {
            boolean sig = k.getKeyUse() == null || KeyUse.SIGNATURE.equals(k.getKeyUse());
            if (sig && k.getKeyID() != null && k.getAlgorithm() != null && ALLOWED.contains(k.getAlgorithm().getName())) {
                fresh.put(k.getKeyID(), k);
            }
        }
        keys = fresh;
        fetchedAt = clock.getAsLong();
        fetches++;
    }

    /** A failed fetch counts for the rate limit too, and the old set stays. */
    private boolean tryRefresh(long now) {
        if (failedAt != null && now - failedAt < minRefetchInterval) {
            return false;
        }
        try {
            refresh();
        } catch (RuntimeException e) {
            failedAt = now;
            return false;
        }
        failedAt = null;
        return true;
    }

    private JWK keyFor(String kid) throws UnknownKeyException {
        Long at = fetchedAt;
        JWK known = keys.get(kid);
        if (known != null && at != null && clock.getAsLong() - at < cacheTtl) {
            return known; // without the lock: somebody else's unknown kid and a slow issuer must not hold this up
        }
        return refreshedKeyFor(kid);
    }

    private synchronized JWK refreshedKeyFor(String kid) throws UnknownKeyException {
        long now = clock.getAsLong();
        if (fetchedAt == null || now - fetchedAt >= cacheTtl) {
            if (!tryRefresh(now)) {
                throw new KeysUnavailableException();
            }
        } else if (!keys.containsKey(kid) && now - fetchedAt >= minRefetchInterval) {
            tryRefresh(now);
        }
        JWK key = keys.get(kid);
        if (key == null) {
            throw new UnknownKeyException(kid);
        }
        return key;
    }

    public JWTClaimsSet verify(String token) throws InvalidTokenException {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            String kid = jwt.getHeader().getKeyID();
            if (kid == null) {
                throw new InvalidTokenException("token has no kid");
            }
            JWTClaimsSet claims = Algorithms.verify(keyFor(kid), token);
            long now = clock.getAsLong();
            if (claims.getExpirationTime() == null || claims.getIssueTime() == null || claims.getSubject() == null) {
                throw new InvalidTokenException("missing exp, iat or sub");
            }
            if (claims.getExpirationTime().getTime() / 1000 + leeway <= now) {
                throw new InvalidTokenException("token has expired");
            }
            if (claims.getNotBeforeTime() != null && claims.getNotBeforeTime().getTime() / 1000 - leeway > now) {
                throw new InvalidTokenException("token is not valid yet");
            }
            if (!issuer.equals(claims.getIssuer())) {
                throw new InvalidTokenException("wrong issuer");
            }
            List<String> aud = claims.getAudience();
            if (aud == null || !aud.contains(audience)) {
                throw new InvalidTokenException("wrong audience");
            }
            return claims;
        } catch (ParseException | JOSEException e) {
            throw new InvalidTokenException(e.getMessage());
        }
    }
}
