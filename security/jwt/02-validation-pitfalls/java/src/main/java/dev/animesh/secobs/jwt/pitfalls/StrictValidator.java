// The strict validator with nimbus: one expected algorithm per key, kid as an index only,
// required claims, exact iss and aud, one bounded clock skew, a lifetime cap.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.pitfalls;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.util.Date;
import java.util.Set;
import java.util.function.LongSupplier;

public class StrictValidator {
    public static final class Rejected extends Exception {
        Rejected(String msg) {
            super(msg);
        }
    }

    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
    private final LongSupplier clock;
    private final int leeway;
    private final long maxLifetime;

    public StrictValidator(RSAKey publicKey, String issuer, String audience, int leeway, long maxLifetime, LongSupplier clock) {
        if (leeway > 300) {
            throw new IllegalArgumentException("a leeway above 5 minutes hides clock problems");
        }
        this.clock = clock;
        this.leeway = leeway;
        this.maxLifetime = maxLifetime;
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256,
                new ImmutableJWKSet<>(new JWKSet(publicKey))));
        DefaultJWTClaimsVerifier<SecurityContext> claims = new DefaultJWTClaimsVerifier<>(audience,
                new JWTClaimsSet.Builder().issuer(issuer).build(), Set.of("exp", "iat", "sub", "iss", "aud")) {
            @Override
            protected Date currentTime() {
                return new Date(clock.getAsLong() * 1000);
            }
        };
        claims.setMaxClockSkew(leeway);
        processor.setJWTClaimsSetVerifier(claims);
    }

    public JWTClaimsSet validate(String token) throws Rejected {
        try {
            if (!(JWTParser.parse(token) instanceof SignedJWT jws)) {
                throw new Rejected("unsecured or encrypted JWTs are not accepted here");
            }
            String kid = jws.getHeader().getKeyID();
            if (kid == null || !KeyStores.KID.matcher(kid).matches()) {
                throw new Rejected("missing or malformed kid");
            }
            JWTClaimsSet claims = processor.process(jws, null);
            long now = clock.getAsLong();
            long iat = claims.getIssueTime().getTime() / 1000;
            if (iat - leeway > now) {
                throw new Rejected("issued in the future (clock skew beyond the leeway)");
            }
            if (claims.getExpirationTime().getTime() / 1000 - iat > maxLifetime) {
                throw new Rejected("lifetime longer than allowed");
            }
            return claims;
        } catch (Rejected e) {
            throw e;
        } catch (Exception e) {
            throw new Rejected(e.getMessage());
        }
    }
}
