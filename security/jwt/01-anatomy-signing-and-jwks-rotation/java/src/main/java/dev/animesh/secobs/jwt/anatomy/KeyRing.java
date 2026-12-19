// Signing keys with kid, pre-publication and an overlap window (next -> active -> retiring -> removed).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;

public class KeyRing {
    public static final class RotationTooEarlyException extends RuntimeException {
        RotationTooEarlyException(String msg) {
            super(msg);
        }
    }

    public static final class Managed {
        final JWK key;
        String state;
        final long publishedAt;
        long retireAt;

        Managed(JWK key, String state, long publishedAt) {
            this.key = key;
            this.state = state;
            this.publishedAt = publishedAt;
        }

        public String kid() {
            return key.getKeyID();
        }
    }

    private final String alg;
    private final LongSupplier clock;
    private final long tokenTtl;
    private final long maxSkew;
    private final long jwksCacheTtl;
    private final boolean prepublish;
    private final String issuer;
    private final String audience;
    private final List<Managed> keys = new ArrayList<>();
    private int serial;

    public KeyRing(String alg, LongSupplier clock, long tokenTtl, long maxSkew, long jwksCacheTtl, boolean prepublish,
                   String issuer, String audience) {
        if ("HS256".equals(alg)) {
            throw new IllegalArgumentException("a JWKS key ring needs an asymmetric algorithm");
        }
        this.alg = alg;
        this.clock = clock;
        this.tokenTtl = tokenTtl;
        this.maxSkew = maxSkew;
        this.jwksCacheTtl = jwksCacheTtl;
        this.prepublish = prepublish;
        this.issuer = issuer;
        this.audience = audience;
        add("active");
        if (prepublish) {
            add("next");
        }
    }

    public long overlap() {
        return tokenTtl + maxSkew + jwksCacheTtl;
    }

    public long jwksCacheTtl() {
        return jwksCacheTtl;
    }

    public long tokenTtl() {
        return tokenTtl;
    }

    public String issuer() {
        return issuer;
    }

    public String audience() {
        return audience;
    }

    private Managed add(String state) {
        serial++;
        try {
            JWK key = Algorithms.newKey(alg, "tmp");
            String thumb = key.computeThumbprint().toString().substring(0, 12);
            JWK withKid = Algorithms.newKeyWithKid(key, alg.toLowerCase() + "-" + String.format("%03d", serial) + "-" + thumb);
            Managed m = new Managed(withKid, state, clock.getAsLong());
            keys.add(m);
            return m;
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    public synchronized Managed active() {
        return byState("active").get(0);
    }

    public synchronized List<Managed> byState(String state) {
        return keys.stream().filter(k -> k.state.equals(state)).toList();
    }

    public synchronized Managed rotate() {
        long now = clock.getAsLong();
        Managed old = active();
        if (prepublish) {
            Managed next = byState("next").get(0);
            long waited = now - next.publishedAt;
            if (waited < jwksCacheTtl) {
                throw new RotationTooEarlyException(next.kid() + " published " + waited + "s ago, caches keep JWKS for "
                        + jwksCacheTtl + "s");
            }
            next.state = "active";
            add("next");
        } else {
            add("active");
        }
        old.state = "retiring";
        old.retireAt = now + overlap();
        return active();
    }

    public synchronized List<String> purge(boolean force) {
        long now = clock.getAsLong();
        List<Managed> gone = keys.stream().filter(k -> k.state.equals("retiring") && (force || k.retireAt <= now)).toList();
        keys.removeAll(gone);
        return gone.stream().map(Managed::kid).toList();
    }

    public synchronized JWKSet jwks() {
        return new JWKSet(keys.stream().map(k -> Algorithms.publicJwk(k.key)).toList());
    }

    public synchronized Map<String, List<String>> states() {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (String s : List.of("next", "active", "retiring")) {
            out.put(s, byState(s).stream().map(Managed::kid).toList());
        }
        return out;
    }

    public synchronized String sign(String sub) throws JOSEException {
        long now = clock.getAsLong();
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(issuer).audience(audience).subject(sub)
                .issueTime(new Date(now * 1000)).expirationTime(new Date((now + tokenTtl) * 1000)).build();
        return Algorithms.sign(active().key, claims);
    }
}
