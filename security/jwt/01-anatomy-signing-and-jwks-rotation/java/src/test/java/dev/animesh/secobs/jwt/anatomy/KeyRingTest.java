// Key rotation and the caching verifier on a fake clock. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.JWTClaimsSet;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.Test;

class KeyRingTest {
    final long[] t = {1_700_000_000L};
    final LongSupplier clock = () -> t[0];

    KeyRing ring(boolean prepublish) {
        return new KeyRing("ES256", clock, 300, 60, 300, prepublish, "https://issuer.lab.test", "lab-api");
    }

    JwksVerifier verifier(KeyRing ring, long cacheTtl, long minRefetch) {
        return new JwksVerifier(ring::jwks, ring.issuer(), ring.audience(), clock, cacheTtl, minRefetch, 30);
    }

    @Test
    void refusesHs256AndPublishesTheNextKeyFirst() {
        assertThatThrownBy(() -> new KeyRing("HS256", clock, 1, 1, 1, true, "i", "a")).isInstanceOf(IllegalArgumentException.class);
        KeyRing ring = ring(true);
        assertThat(ring.states().get("next")).hasSize(1);
        assertThat(ring.jwks().getKeys()).hasSize(2);
        assertThat(ring.overlap()).isEqualTo(660);
    }

    @Test
    void rotationWaitsForTheCacheTtlThenOldTokensLiveThroughTheOverlap() throws Exception {
        KeyRing ring = ring(true);
        JwksVerifier v = verifier(ring, 0, 0);
        String old = ring.sign("alice");
        t[0] += 299;
        assertThatThrownBy(ring::rotate).isInstanceOf(KeyRing.RotationTooEarlyException.class);
        t[0] += 1;
        ring.rotate();
        String fresh = ring.sign("alice");
        assertThat(v.verify(old).getSubject()).isEqualTo("alice");
        assertThat(v.verify(fresh).getSubject()).isEqualTo("alice");
        assertThat(ring.purge(false)).isEmpty();
        t[0] += 660;
        assertThat(ring.purge(false)).hasSize(1);
        assertThatThrownBy(() -> v.verify(old)).isInstanceOf(JwksVerifier.UnknownKeyException.class);
    }

    @Test
    void withoutPrepublicationACachedVerifierMissesTheNewKey() throws Exception {
        KeyRing ring = ring(false);
        JwksVerifier v = verifier(ring, 300, 10_000);
        v.verify(ring.sign("bob"));
        ring.rotate();
        assertThatThrownBy(() -> v.verify(ring.sign("bob"))).isInstanceOf(JwksVerifier.UnknownKeyException.class);
        t[0] += 300;
        assertThat(v.verify(ring.sign("bob")).getSubject()).isEqualTo("bob");
        assertThat(ring.purge(true)).hasSize(1);
    }

    @Test
    void withPrepublicationTheCachedJwksAlreadyHasTheKey() throws Exception {
        KeyRing ring = ring(true);
        JwksVerifier v = verifier(ring, 300, 10_000);
        t[0] += 10;
        v.verify(ring.sign("bob"));
        t[0] += 290;
        ring.rotate();
        assertThat(v.verify(ring.sign("bob")).getSubject()).isEqualTo("bob");
        assertThat(v.fetches()).isEqualTo(1);
    }

    @Test
    void aKidFloodCausesOneRefetchNotOnePerRequest() throws Exception {
        KeyRing ring = ring(true);
        JwksVerifier v = verifier(ring, 300, 30);
        v.verify(ring.sign("u"));
        JWK stranger = Algorithms.newKey("ES256", "random-kid");
        String forged = Algorithms.sign(stranger, new JWTClaimsSet.Builder().subject("u").build());
        t[0] += 31;
        for (int i = 0; i < 1000; i++) {
            assertThatThrownBy(() -> v.verify(forged)).isInstanceOf(JwksVerifier.UnknownKeyException.class);
        }
        assertThat(v.fetches()).isEqualTo(2);
    }

    @Test
    void anUnreachableIssuerIsAskedEvery30sNotOnEveryRequest() throws Exception {
        KeyRing ring = ring(true);
        int[] calls = {0};
        boolean[] down = {true};
        JwksVerifier v = new JwksVerifier(() -> {
            calls[0]++;
            if (down[0]) {
                throw new IllegalStateException("cannot fetch JWKS");
            }
            return ring.jwks();
        }, ring.issuer(), ring.audience(), clock, 300, 30, 30);
        String token = ring.sign("u");
        for (int i = 0; i < 100; i++) {
            assertThatThrownBy(() -> v.verify(token)).isInstanceOf(JwksVerifier.KeysUnavailableException.class);
        }
        assertThat(calls[0]).isEqualTo(1);
        down[0] = false;
        t[0] += 30;
        assertThat(v.verify(token).getSubject()).isEqualTo("u");
        down[0] = true;
        t[0] += 31;
        String forged = Algorithms.sign(Algorithms.newKey("ES256", "random"), new JWTClaimsSet.Builder().subject("u").build());
        for (int i = 0; i < 100; i++) {
            assertThatThrownBy(() -> v.verify(forged)).isInstanceOf(JwksVerifier.UnknownKeyException.class);
            assertThat(v.verify(token).getSubject()).isEqualTo("u"); // the cached keys work until the cache expires
        }
        assertThat(calls[0]).isEqualTo(3);
    }

    @Test
    void aSlowRefetchDoesNotHoldUpRequestsWithAKnownKey() throws Exception {
        KeyRing ring = ring(true);
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch answer = new CountDownLatch(1);
        int[] calls = {0};
        JwksVerifier v = new JwksVerifier(() -> {
            if (calls[0]++ > 0) {
                asked.countDown();
                try {
                    answer.await(30, TimeUnit.SECONDS); // the issuer takes its time
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }
            return ring.jwks();
        }, ring.issuer(), ring.audience(), clock, 300, 30, 30);
        String token = ring.sign("u");
        v.verify(token);
        t[0] += 31;
        String forged = Algorithms.sign(Algorithms.newKey("ES256", "random"), new JWTClaimsSet.Builder().subject("u").build());
        CompletableFuture<Void> attacker = CompletableFuture.runAsync(() ->
                assertThatThrownBy(() -> v.verify(forged)).isInstanceOf(JwksVerifier.UnknownKeyException.class),
                r -> new Thread(r).start());
        assertThat(asked.await(30, TimeUnit.SECONDS)).isTrue();
        try {
            assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertThat(v.verify(token).getSubject()).isEqualTo("u"));
        } finally {
            answer.countDown();
        }
        attacker.get(30, TimeUnit.SECONDS);
    }

    @Test
    void claimsAreCheckedWithLeewayOnTheInjectedClock() throws Exception {
        KeyRing ring = ring(true);
        JwksVerifier v = verifier(ring, 300, 30);
        JWK key = ring.active().key;
        String notYet = Algorithms.sign(key, new JWTClaimsSet.Builder().issuer(ring.issuer()).audience("lab-api").subject("u")
                .issueTime(new Date(t[0] * 1000)).notBeforeTime(new Date((t[0] + 60) * 1000))
                .expirationTime(new Date((t[0] + 300) * 1000)).build());
        assertThatThrownBy(() -> v.verify(notYet)).hasMessageContaining("not valid yet");
        t[0] += 329;
        assertThat(v.verify(notYet).getSubject()).isEqualTo("u");
        t[0] += 1;
        assertThatThrownBy(() -> v.verify(notYet)).hasMessageContaining("expired");
    }

    @Test
    void wrongIssuerAudienceMissingClaimsNoKidAndGarbageAreRejected() throws Exception {
        KeyRing ring = ring(true);
        JwksVerifier v = verifier(ring, 300, 30);
        JWK key = ring.active().key;
        Date now = new Date(t[0] * 1000);
        Date later = new Date((t[0] + 300) * 1000);
        String wrongIss = Algorithms.sign(key, new JWTClaimsSet.Builder().issuer("https://evil.test").audience("lab-api")
                .subject("u").issueTime(now).expirationTime(later).build());
        String wrongAud = Algorithms.sign(key, new JWTClaimsSet.Builder().issuer(ring.issuer()).audience("other")
                .subject("u").issueTime(now).expirationTime(later).build());
        String noExp = Algorithms.sign(key, new JWTClaimsSet.Builder().issuer(ring.issuer()).audience("lab-api").subject("u").build());
        assertThatThrownBy(() -> v.verify(wrongIss)).hasMessageContaining("issuer");
        assertThatThrownBy(() -> v.verify(wrongAud)).hasMessageContaining("audience");
        assertThatThrownBy(() -> v.verify(noExp)).hasMessageContaining("missing");
        assertThatThrownBy(() -> v.verify("not.a.jwt")).isInstanceOf(JwksVerifier.InvalidTokenException.class);
        String token = signedWithoutKid(key);
        assertThatThrownBy(() -> v.verify(token)).hasMessageContaining("no kid");
    }

    private static String signedWithoutKid(JWK key) throws Exception {
        com.nimbusds.jwt.SignedJWT jwt = new com.nimbusds.jwt.SignedJWT(
                new com.nimbusds.jose.JWSHeader(com.nimbusds.jose.JWSAlgorithm.ES256), new JWTClaimsSet.Builder().subject("u").build());
        jwt.sign(Algorithms.signer(key));
        return jwt.serialize();
    }

    @Test
    void encryptionKeysAndUnknownAlgorithmsInTheJwksAreIgnored() throws Exception {
        KeyRing ring = ring(true);
        List<JWK> keys = new ArrayList<>(ring.jwks().getKeys());
        JWK enc = new com.nimbusds.jose.jwk.gen.ECKeyGenerator(com.nimbusds.jose.jwk.Curve.P_256).keyID("enc")
                .keyUse(KeyUse.ENCRYPTION).algorithm(com.nimbusds.jose.JWEAlgorithm.ECDH_ES).generate().toPublicJWK();
        keys.add(enc);
        JwksVerifier v = new JwksVerifier(() -> new JWKSet(keys), ring.issuer(), ring.audience(), clock, 300, 30, 30);
        assertThat(v.verify(ring.sign("u")).getSubject()).isEqualTo("u");
        String encKid = Algorithms.sign(Algorithms.newKeyWithKid(ring.active().key, "enc"), new JWTClaimsSet.Builder().subject("u").build());
        assertThatThrownBy(() -> v.verify(encKid)).isInstanceOf(JwksVerifier.UnknownKeyException.class);
    }
}
