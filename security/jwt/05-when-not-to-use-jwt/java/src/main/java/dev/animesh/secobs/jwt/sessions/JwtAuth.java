// A self-contained ES256 JWT: no lookup per request, and no way to take it back before exp.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.sessions;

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
import java.util.function.LongSupplier;

public class JwtAuth {
    private final ECKey key;
    private final LongSupplier clock;
    private final long ttl;

    public JwtAuth(LongSupplier clock, long ttl) throws JOSEException {
        this.key = new ECKeyGenerator(Curve.P_256).generate();
        this.clock = clock;
        this.ttl = ttl;
    }

    public String issue(String sub, List<String> permissions) throws JOSEException {
        long now = clock.getAsLong();
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer("https://issuer.lab.test").audience("lab-api").subject(sub)
                .issueTime(new Date(now * 1000)).expirationTime(new Date((now + ttl) * 1000)).claim("permissions", permissions).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), claims);
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    public JWTClaimsSet verify(String token) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
        if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm()) || !jwt.verify(new ECDSAVerifier(key.toPublicJWK()))) {
            throw new IllegalArgumentException("bad signature");
        }
        JWTClaimsSet c = jwt.getJWTClaimsSet();
        if (c.getExpirationTime().getTime() / 1000 <= clock.getAsLong()) {
            throw new IllegalArgumentException("token has expired");
        }
        return c;
    }
}
