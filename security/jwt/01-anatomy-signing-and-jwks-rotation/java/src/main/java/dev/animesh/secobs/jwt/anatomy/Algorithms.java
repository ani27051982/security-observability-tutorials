// HS256, RS256, ES256 and EdDSA with nimbus-jose-jwt: generate, sign, verify, publish, measure.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Algorithms {
    public static final List<String> ALL = List.of("HS256", "RS256", "ES256", "EdDSA");

    private Algorithms() {}

    /** A fresh key carrying its kid and algorithm; HS256 is a 256-bit shared secret. */
    public static JWK newKey(String alg, String kid) throws JOSEException {
        return switch (alg) {
            case "HS256" -> new OctetSequenceKeyGenerator(256).keyID(kid).algorithm(JWSAlgorithm.HS256).generate();
            case "RS256" -> new RSAKeyGenerator(2048).keyID(kid).algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).generate();
            case "ES256" -> new ECKeyGenerator(Curve.P_256).keyID(kid).algorithm(JWSAlgorithm.ES256).keyUse(KeyUse.SIGNATURE).generate();
            case "EdDSA" -> new OctetKeyPairGenerator(Curve.Ed25519).keyID(kid).algorithm(JWSAlgorithm.EdDSA)
                    .keyUse(KeyUse.SIGNATURE).generate();
            default -> throw new IllegalArgumentException("unsupported algorithm " + alg);
        };
    }

    /** The same key material under another kid. */
    public static JWK newKeyWithKid(JWK key, String kid) {
        java.util.Map<String, Object> json = new java.util.HashMap<>(key.toJSONObject());
        json.put("kid", kid);
        try {
            return JWK.parse(json);
        } catch (ParseException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The public half; an HS256 secret has none, publishing it would let every verifier sign. */
    public static JWK publicJwk(JWK key) {
        if (key instanceof OctetSequenceKey) {
            throw new IllegalArgumentException("an HS256 secret must never be published");
        }
        return key.toPublicJWK();
    }

    static JWSSigner signer(JWK key) throws JOSEException {
        if (key instanceof OctetSequenceKey k) {
            return new MACSigner(k);
        } else if (key instanceof RSAKey k) {
            return new RSASSASigner(k);
        } else if (key instanceof ECKey k) {
            return new ECDSASigner(k);
        }
        return new Ed25519Signer((OctetKeyPair) key);
    }

    static JWSVerifier verifier(JWK key) throws JOSEException {
        if (key instanceof OctetSequenceKey k) {
            return new MACVerifier(k);
        } else if (key instanceof RSAKey k) {
            return new RSASSAVerifier(k.toPublicJWK());
        } else if (key instanceof ECKey k) {
            return new ECDSAVerifier(k.toPublicJWK());
        }
        return new Ed25519Verifier(((OctetKeyPair) key).toPublicJWK());
    }

    public static String sign(JWK key, JWTClaimsSet claims) throws JOSEException {
        JWSAlgorithm alg = JWSAlgorithm.parse(key.getAlgorithm().getName());
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(alg).type(com.nimbusds.jose.JOSEObjectType.JWT)
                .keyID(key.getKeyID()).build(), claims);
        jwt.sign(signer(key));
        return jwt.serialize();
    }

    /** Verify with the key's own algorithm; a header naming another algorithm is refused. */
    public static JWTClaimsSet verify(JWK key, String token) throws JOSEException, ParseException {
        SignedJWT jwt = SignedJWT.parse(token);
        if (!jwt.getHeader().getAlgorithm().getName().equals(key.getAlgorithm().getName())) {
            throw new JOSEException("algorithm " + jwt.getHeader().getAlgorithm() + " does not match the key");
        }
        if (!jwt.verify(verifier(key))) {
            throw new JOSEException("bad signature");
        }
        return jwt.getJWTClaimsSet();
    }

    public static JWTClaimsSet sampleClaims() {
        return new JWTClaimsSet.Builder().issuer("https://issuer.lab.test").subject("user-42").audience("lab-api")
                .issueTime(new java.util.Date(1_700_000_000_000L)).expirationTime(new java.util.Date(1_700_000_300_000L))
                .claim("scope", "orders:read").build();
    }

    /** Characters on the wire per algorithm for the same claims. */
    public static Map<String, Integer> sizeTable() throws JOSEException {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (String alg : ALL) {
            out.put(alg, sign(newKey(alg, "k1"), sampleClaims()).length());
        }
        return out;
    }
}
