// Issue and verify short-lived ES256 access tokens with jti and ver; each revocation check is one lookup.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.function.LongSupplier;

public class TokenService {
    public static class Invalid extends Exception {
        public Invalid(String msg) {
            super(msg);
        }
    }

    public static final class Revoked extends Invalid {
        Revoked(String msg) {
            super(msg);
        }
    }

    public static final String ISSUER = "https://issuer.lab.test";
    public static final String AUDIENCE = "lab-api";
    private final ECKey key;
    private final Stores.DenyList denyList;
    private final Stores.Versions versions;
    private final LongSupplier clock;
    private final long accessTtl;
    private final long leeway;
    private final boolean checkDenyList;
    private final boolean checkVersions;
    private long lookups;

    public TokenService(Stores.DenyList denyList, Stores.Versions versions, LongSupplier clock, long accessTtl, long leeway,
                        boolean checkDenyList, boolean checkVersions) throws JOSEException {
        this.key = new ECKeyGenerator(Curve.P_256).generate();
        this.denyList = denyList;
        this.versions = versions;
        this.clock = clock;
        this.accessTtl = accessTtl;
        this.leeway = leeway;
        this.checkDenyList = checkDenyList;
        this.checkVersions = checkVersions;
    }

    public long accessTtl() {
        return accessTtl;
    }

    public synchronized long lookups() {
        return lookups;
    }

    public String issue(String sub) throws JOSEException {
        long now = clock.getAsLong();
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(ISSUER).audience(AUDIENCE).subject(sub)
                .issueTime(new Date(now * 1000)).expirationTime(new Date((now + accessTtl) * 1000))
                .jwtID(UUID.randomUUID().toString().replace("-", "")).claim("ver", versions.current(sub)).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), claims);
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    /** Signature and claims only: what a purely stateless API checks. */
    public JWTClaimsSet decode(String token) throws Invalid {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm()) || !jwt.verify(new ECDSAVerifier(key.toPublicJWK()))) {
                throw new Invalid("bad signature");
            }
            JWTClaimsSet c = jwt.getJWTClaimsSet();
            if (!ISSUER.equals(c.getIssuer()) || !List.of(AUDIENCE).equals(c.getAudience()) || c.getJWTID() == null
                    || c.getExpirationTime() == null || c.getClaim("ver") == null) {
                throw new Invalid("wrong issuer or audience, or missing claims");
            }
            if (c.getExpirationTime().getTime() / 1000 + leeway <= clock.getAsLong()) {
                throw new Invalid("token has expired");
            }
            return c;
        } catch (Invalid e) {
            throw e;
        } catch (Exception e) {
            throw new Invalid("malformed: " + e.getMessage());
        }
    }

    public JWTClaimsSet verify(String token) throws Invalid {
        JWTClaimsSet c = decode(token);
        if (checkDenyList) {
            count();
            if (denyList.isRevoked(c.getJWTID())) {
                throw new Revoked("token was revoked (jti on the deny-list)");
            }
        }
        if (checkVersions) {
            count();
            if (((Number) c.getClaim("ver")).intValue() != versions.current(c.getSubject())) {
                throw new Revoked("token version is outdated (logged out everywhere)");
            }
        }
        return c;
    }

    private synchronized void count() {
        lookups++;
    }

    public JWTClaimsSet revoke(String token) throws Invalid {
        JWTClaimsSet c = decode(token);
        denyList.revoke(c.getJWTID(), c.getExpirationTime().getTime() / 1000);
        return c;
    }

    public int revokeAll(String sub) {
        return versions.bump(sub);
    }
}
