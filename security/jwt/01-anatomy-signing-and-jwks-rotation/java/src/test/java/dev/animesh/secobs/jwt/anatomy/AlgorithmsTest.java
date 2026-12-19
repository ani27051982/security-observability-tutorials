// Anatomy and the four algorithms: round trips, tampering, sizes, and never publishing a secret.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

class AlgorithmsTest {
    @Test
    void splitShowsThreeSegmentsAndTheSigningInput() throws Exception {
        String token = Anatomy.hs256ByHand("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", "{\"sub\":\"u1\"}", new byte[32]);
        Anatomy.Parts p = Anatomy.split(token);
        assertThat(p.headerJson()).isEqualTo("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
        assertThat(p.payloadJson()).isEqualTo("{\"sub\":\"u1\"}");
        assertThat(p.signature()).hasSize(32);
        assertThat(token).startsWith(p.signingInput());
        assertThatThrownBy(() -> Anatomy.split("a.b")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void hs256ByHandVerifiesWithNimbus() throws Exception {
        byte[] secret = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
        String token = Anatomy.hs256ByHand("{\"alg\":\"HS256\"}", "{\"sub\":\"u1\"}", secret);
        JWK key = JWK.parse(Map.of("kty", "oct", "k", Anatomy.b64(secret), "alg", "HS256"));
        assertThat(Algorithms.verify(key, token).getSubject()).isEqualTo("u1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"HS256", "RS256", "ES256", "EdDSA"})
    void everyAlgorithmRoundTripsAndDetectsTampering(String alg) throws Exception {
        JWK key = Algorithms.newKey(alg, "k1");
        String token = Algorithms.sign(key, new JWTClaimsSet.Builder().subject("u1").claim("role", "user").build());
        assertThat(Algorithms.verify(key, token).getStringClaim("role")).isEqualTo("user");
        String[] s = token.split("\\.");
        String forged = s[0] + "." + Anatomy.b64("{\"sub\":\"u1\",\"role\":\"admin\"}".getBytes(StandardCharsets.UTF_8)) + "." + s[2];
        assertThatThrownBy(() -> Algorithms.verify(key, forged)).isInstanceOf(JOSEException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"RS256", "ES256", "EdDSA"})
    void publishedKeysHaveNoPrivateParts(String alg) throws Exception {
        JWK pub = Algorithms.publicJwk(Algorithms.newKey(alg, "k1"));
        assertThat(pub.isPrivate()).isFalse();
        assertThat(pub.toJSONObject()).doesNotContainKeys("d", "p", "q");
    }

    @Test
    void anHs256SecretIsNeverPublishedAndUnknownAlgorithmsAreRefused() {
        assertThatThrownBy(() -> Algorithms.publicJwk(Algorithms.newKey("HS256", "k"))).hasMessageContaining("never");
        assertThatThrownBy(() -> Algorithms.newKey("HS1", "k")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aHeaderNamingAnotherAlgorithmIsRefused() throws Exception {
        JWK es = Algorithms.newKey("ES256", "k1");
        JWK rs = Algorithms.newKey("RS256", "k1");
        String token = Algorithms.sign(rs, new JWTClaimsSet.Builder().subject("u").build());
        assertThatThrownBy(() -> Algorithms.verify(es, token)).hasMessageContaining("does not match");
    }

    @Test
    void sizesOrderHs256ThenEcThenRsa() throws Exception {
        Map<String, Integer> sizes = Algorithms.sizeTable();
        assertThat(sizes.get("HS256")).isLessThan(sizes.get("ES256"));
        assertThat(sizes.get("ES256")).isEqualTo(sizes.get("EdDSA"));
        assertThat(sizes.get("RS256") - sizes.get("ES256")).isEqualTo(256);
    }
}
