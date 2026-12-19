// Sign then encrypt: an ES256 JWS as the payload of an RSA-OAEP-256 + A256GCM JWE (cty "JWT"),
// a naive consumer that decrypts and believes, and a strict one that verifies the inner signature.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.jwe;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.DirectEncrypter;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.util.Map;
import java.util.function.LongSupplier;
import javax.crypto.SecretKey;

public final class Nested {
    public static final String ISSUER = "https://issuer.lab.test";
    public static final String AUDIENCE = "payments-api";

    private Nested() {}

    public static final class Rejected extends Exception {
        Rejected(String msg) {
            super(msg);
        }
    }

    public static ECKey newIssuerKey(String kid) throws JOSEException {
        return new ECKeyGenerator(Curve.P_256).keyID(kid).algorithm(JWSAlgorithm.ES256).keyUse(KeyUse.SIGNATURE).generate();
    }

    public static RSAKey newRecipientKey() throws JOSEException {
        return new RSAKeyGenerator(2048).keyID("enc-1").algorithm(JWEAlgorithm.RSA_OAEP_256).keyUse(KeyUse.ENCRYPTION).generate();
    }

    public static SignedJWT sign(ECKey issuer, JWTClaimsSet claims) throws JOSEException {
        SignedJWT jws = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType.JWT).keyID(issuer.getKeyID()).build(), claims);
        jws.sign(new ECDSASigner(issuer));
        return jws;
    }

    public static String encrypt(Payload payload, RSAKey recipientPublic, JWEAlgorithm alg, EncryptionMethod enc, boolean cty)
            throws JOSEException {
        JWEHeader.Builder h = new JWEHeader.Builder(alg, enc).keyID(recipientPublic.getKeyID());
        if (cty) {
            h.contentType("JWT");
        }
        JWEObject jwe = new JWEObject(h.build(), payload);
        jwe.encrypt(new RSAEncrypter(recipientPublic.toRSAPublicKey()));
        return jwe.serialize();
    }

    public static String issueNested(ECKey issuer, RSAKey recipientPublic, JWTClaimsSet claims) throws JOSEException {
        return encrypt(new Payload(sign(issuer, claims)), recipientPublic, JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM, true);
    }

    /** Decrypts (any algorithm) and believes: unsigned JWEs pass, inner signatures are never checked. */
    public static Map<String, Object> naive(RSAKey recipient, String token) throws Rejected {
        try {
            JWEObject jwe = JWEObject.parse(token);
            jwe.decrypt(new RSADecrypter(recipient));
            String text = jwe.getPayload().toString();
            if (text.chars().filter(c -> c == '.').count() == 2) {
                return SignedJWT.parse(text).getJWTClaimsSet().toJSONObject();
            }
            return jwe.getPayload().toJSONObject();
        } catch (Exception e) {
            throw new Rejected(e.getClass().getSimpleName());
        }
    }

    /** Pinned algorithms, cty JWT, a signed JWT inside from the trusted issuer, then claims. */
    public static JWTClaimsSet strict(RSAKey recipient, ECKey trustedIssuer, String token, LongSupplier clock) throws Rejected {
        JWEObject jwe;
        try {
            jwe = JWEObject.parse(token);
        } catch (java.text.ParseException e) {
            throw new Rejected("not a compact JWE (5 segments)");
        }
        if (!JWEAlgorithm.RSA_OAEP_256.equals(jwe.getHeader().getAlgorithm())
                || !EncryptionMethod.A256GCM.equals(jwe.getHeader().getEncryptionMethod())) {
            throw new Rejected("decryption failed: algorithm not allowed");
        }
        try {
            jwe.decrypt(new RSADecrypter(recipient));
        } catch (JOSEException e) {
            throw new Rejected("decryption failed: " + e.getMessage());
        }
        if (!"JWT".equalsIgnoreCase(jwe.getHeader().getContentType() == null ? "" : jwe.getHeader().getContentType().toString())) {
            throw new Rejected("the JWE does not carry a signed JWT (cty must be JWT)");
        }
        SignedJWT inner = jwe.getPayload().toSignedJWT();
        if (inner == null) {
            throw new Rejected("the JWE does not carry a signed JWT");
        }
        try {
            if (!trustedIssuer.getKeyID().equals(inner.getHeader().getKeyID())) {
                throw new Rejected("inner JWS signed by an unknown key");
            }
            if (!JWSAlgorithm.ES256.equals(inner.getHeader().getAlgorithm()) || !inner.verify(new ECDSAVerifier(trustedIssuer.toPublicJWK()))) {
                throw new Rejected("inner signature invalid");
            }
            JWTClaimsSet c = inner.getJWTClaimsSet();
            if (c.getExpirationTime() == null || c.getIssueTime() == null || c.getSubject() == null) {
                throw new Rejected("missing claims");
            }
            if (!ISSUER.equals(c.getIssuer())) {
                throw new Rejected("wrong issuer");
            }
            if (c.getAudience() == null || !c.getAudience().contains(AUDIENCE)) {
                throw new Rejected("wrong audience");
            }
            if (c.getExpirationTime().getTime() / 1000 + 30 <= clock.getAsLong()) {
                throw new Rejected("expired");
            }
            return c;
        } catch (Rejected e) {
            throw e;
        } catch (Exception e) {
            throw new Rejected("inner token invalid: " + e.getMessage());
        }
    }

    /** dir + A256GCM: a server encrypting claims for itself (one 256-bit key, no RSA). */
    public static String selfEncrypted(JWTClaimsSet claims, SecretKey key) throws JOSEException {
        JWEObject jwe = new JWEObject(new JWEHeader(JWEAlgorithm.DIR, EncryptionMethod.A256GCM), new Payload(claims.toJSONObject()));
        jwe.encrypt(new DirectEncrypter(key));
        return jwe.serialize();
    }

    public static Map<String, Object> openSelfEncrypted(String token, SecretKey key) throws Exception {
        JWEObject jwe = JWEObject.parse(token);
        jwe.decrypt(new DirectDecrypter(key));
        return jwe.getPayload().toJSONObject();
    }
}
