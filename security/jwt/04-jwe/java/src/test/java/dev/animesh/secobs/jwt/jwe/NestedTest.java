// What a JWE hides and what it does not prove; the strict consumer's rules. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.jwe;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class NestedTest {
    static final long NOW = 1_800_000_000L;
    static ECKey issuer;
    static RSAKey recipient;

    @BeforeAll
    static void keys() throws Exception {
        issuer = Nested.newIssuerKey("sig-1");
        recipient = Nested.newRecipientKey();
    }

    static JWTClaimsSet claims(String iss, String aud, long exp, String role) {
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(iss).audience(aud).subject("alice")
                .claim("email", "alice@example.test").issueTime(new Date(NOW * 1000)).expirationTime(new Date(exp * 1000));
        if (role != null) {
            b.claim("role", role);
        }
        return b.build();
    }

    static JWTClaimsSet good() {
        return claims(Nested.ISSUER, Nested.AUDIENCE, NOW + 300, null);
    }

    JWTClaimsSet strict(String token) throws Exception {
        return Nested.strict(recipient, issuer.toPublicJWK(), token, () -> NOW);
    }

    @Test
    void nestedTokenHidesClaimsAndRoundTrips() throws Exception {
        String token = Nested.issueNested(issuer, recipient.toPublicJWK(), good());
        String[] parts = token.split("\\.");
        assertThat(parts).hasSize(5);
        assertThat(new String(Base64.getUrlDecoder().decode(parts[3]))).doesNotContain("alice");
        assertThat(Base64.getUrlDecoder().decode(parts[1])).hasSize(256);
        assertThat(strict(token).getStringClaim("email")).isEqualTo("alice@example.test");
        String jws = Nested.sign(issuer, good()).serialize();
        assertThat(new String(Base64.getUrlDecoder().decode(jws.split("\\.")[1]))).contains("alice@example.test");
    }

    @Test
    void encryptionIsNotAuthentication() throws Exception {
        Payload admin = new Payload(claims(Nested.ISSUER, Nested.AUDIENCE, NOW + 300, "admin").toJSONObject());
        String forged = Nested.encrypt(admin, recipient.toPublicJWK(), JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM, false);
        assertThat(Nested.naive(recipient, forged)).containsEntry("role", "admin");
        assertThatThrownBy(() -> strict(forged)).hasMessageContaining("cty");
        String withCty = Nested.encrypt(admin, recipient.toPublicJWK(), JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM, true);
        assertThatThrownBy(() -> strict(withCty)).hasMessageContaining("does not carry a signed JWT");
    }

    @Test
    void anInnerJwsFromSomeoneElseIsRejected() throws Exception {
        ECKey mallory = Nested.newIssuerKey("sig-1");
        String forged = Nested.issueNested(mallory, recipient.toPublicJWK(), claims(Nested.ISSUER, Nested.AUDIENCE, NOW + 300, "admin"));
        assertThat(Nested.naive(recipient, forged)).containsEntry("role", "admin");
        assertThatThrownBy(() -> strict(forged)).hasMessageContaining("inner signature");
        ECKey otherKid = Nested.newIssuerKey("sig-9");
        assertThatThrownBy(() -> strict(Nested.issueNested(otherKid, recipient.toPublicJWK(), good())))
                .hasMessageContaining("unknown key");
    }

    @Test
    void tamperingAndForeignAlgorithmsAreRejected() throws Exception {
        String token = Nested.issueNested(issuer, recipient.toPublicJWK(), good());
        String[] p = token.split("\\.");
        for (int i : new int[] {2, 3, 4}) {
            String[] t = p.clone();
            t[i] = t[i].substring(0, t[i].length() - 3) + (t[i].endsWith("AAA") ? "BBB" : "AAA");
            assertThatThrownBy(() -> strict(String.join(".", t))).isInstanceOf(Nested.Rejected.class);
        }
        Payload inner = new Payload(Nested.sign(issuer, good()));
        String rsa15 = Nested.encrypt(inner, recipient.toPublicJWK(), JWEAlgorithm.RSA1_5, EncryptionMethod.A128GCM, true);
        assertThat(Nested.naive(recipient, rsa15)).containsEntry("sub", "alice");
        assertThatThrownBy(() -> strict(rsa15)).hasMessageContaining("not allowed");
        assertThatThrownBy(() -> strict(Nested.sign(issuer, good()).serialize())).hasMessageContaining("5 segments");
        assertThatThrownBy(() -> Nested.naive(recipient, "a.b.c.d.e")).isInstanceOf(Nested.Rejected.class);
    }

    @Test
    void innerClaimsAreChecked() throws Exception {
        RSAKey pub = recipient.toPublicJWK();
        assertThatThrownBy(() -> strict(Nested.issueNested(issuer, pub, claims("https://evil.test", Nested.AUDIENCE, NOW + 300, null))))
                .hasMessageContaining("issuer");
        assertThatThrownBy(() -> strict(Nested.issueNested(issuer, pub, claims(Nested.ISSUER, "other", NOW + 300, null))))
                .hasMessageContaining("audience");
        assertThatThrownBy(() -> strict(Nested.issueNested(issuer, pub, claims(Nested.ISSUER, Nested.AUDIENCE, NOW - 3600, null))))
                .hasMessageContaining("expired");
        assertThatThrownBy(() -> strict(Nested.issueNested(issuer, pub, new JWTClaimsSet.Builder().subject("a").build())))
                .hasMessageContaining("missing");
    }

    @Test
    void dirEncryptionForSelfIssuedTokens() throws Exception {
        KeyGenerator gen = KeyGenerator.getInstance("AES");
        gen.init(256);
        SecretKey key = gen.generateKey();
        String token = Nested.selfEncrypted(good(), key);
        assertThat(token.split("\\.")[1]).isEmpty();
        Map<String, Object> back = Nested.openSelfEncrypted(token, key);
        assertThat(back).containsEntry("sub", "alice");
        assertThatThrownBy(() -> Nested.openSelfEncrypted(token, gen.generateKey())).isInstanceOf(Exception.class);
    }
}
