/*
 * Tink envelope encryption: round trip, context binding, rotation, re-wrap with byte-identical data,
 * and crypto-shredding when old KEK keys are deleted.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.envelope;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class EnvelopeCipherTest {

    static byte[] b(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void roundTripWithAFreshDekPerRecord() throws GeneralSecurityException {
        EnvelopeCipher c = new EnvelopeCipher(new KekRing());
        Envelope a = c.encrypt(b("same text"), b("r1"));
        Envelope other = c.encrypt(b("same text"), b("r2"));
        assertThat(c.decrypt(a, b("r1"))).isEqualTo(b("same text"));
        assertThat(a.ciphertext()).isNotEqualTo(other.ciphertext());
        assertThat(a.wrappedDek()).isNotEqualTo(other.wrappedDek());
    }

    @Test
    void movingOrTamperingFails() throws GeneralSecurityException {
        EnvelopeCipher c = new EnvelopeCipher(new KekRing());
        Envelope env = c.encrypt(b("iban"), b("order-1"));
        assertThatThrownBy(() -> c.decrypt(env, b("order-2"))).isInstanceOf(GeneralSecurityException.class);
        byte[] ct = env.ciphertext().clone();
        ct[ct.length - 1] ^= 1;
        assertThatThrownBy(() -> c.decrypt(new Envelope(env.kekKeyId(), env.wrappedDek(), ct), b("order-1")))
                .isInstanceOf(GeneralSecurityException.class);
    }

    /** Runs one action at the moment the next caller asks which key is the primary. */
    static class InterruptedRing extends KekRing {

        interface Action {
            void run() throws GeneralSecurityException;
        }

        Action action;

        InterruptedRing() throws GeneralSecurityException {
        }

        @Override
        public int primaryKeyId() {
            Action now = action;
            action = null;
            if (now != null) {
                try {
                    now.run();
                } catch (GeneralSecurityException e) {
                    throw new IllegalStateException(e);
                }
            }
            return super.primaryKeyId();
        }
    }

    @Test
    void aRotationDuringTheWrapDoesNotMislabelTheRecord() throws GeneralSecurityException {
        InterruptedRing kek = new InterruptedRing();
        EnvelopeCipher c = new EnvelopeCipher(kek);
        kek.action = kek::rotate;
        Envelope env = c.encrypt(b("x"), b("r"));
        kek.primaryKeyId(); // the rotation has happened by now, during the wrap or after it
        Envelope current = c.rewrap(env, b("r"));
        kek.retireAllButPrimary();
        assertThat(c.decrypt(current, b("r"))).isEqualTo(b("x")); // a wrong label skips the re-wrap and loses it
    }

    @Test
    void rotateRewrapRetire() throws GeneralSecurityException {
        KekRing kek = new KekRing();
        EnvelopeCipher c = new EnvelopeCipher(kek);
        SecureRandom rng = new SecureRandom();
        Map<String, Envelope> rows = new HashMap<>();
        for (int i = 0; i < 20; i++) {
            byte[] data = new byte[10_000];
            rng.nextBytes(data);
            rows.put("r" + i, c.encrypt(data, b("r" + i)));
        }
        Map<String, Envelope> backup = new HashMap<>(rows);
        int oldId = kek.primaryKeyId();
        int newId = kek.rotate();
        assertThat(newId).isNotEqualTo(oldId);
        assertThat(kek.keyIds()).containsExactlyInAnyOrder(oldId, newId);
        assertThat(c.decrypt(rows.get("r3"), b("r3"))).hasSize(10_000); // old key still unwraps
        for (var e : rows.entrySet()) {
            Envelope next = c.rewrap(e.getValue(), b(e.getKey()));
            assertThat(next.ciphertext()).isSameAs(e.getValue().ciphertext()); // the data is not even copied
            assertThat(next.kekKeyId()).isEqualTo(newId);
            assertThat(c.rewrap(next, b(e.getKey()))).isSameAs(next);
            e.setValue(next);
        }
        kek.retireAllButPrimary();
        assertThat(kek.keyIds()).containsExactly(newId);
        assertThat(c.decrypt(rows.get("r19"), b("r19"))).hasSize(10_000);
        assertThatThrownBy(() -> c.decrypt(backup.get("r0"), b("r0"))).isInstanceOf(GeneralSecurityException.class);
    }
}
