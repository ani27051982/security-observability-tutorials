/*
 * Without lesson.users nobody can sign in: every password is random. The docs folder gets a welcome file.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.fixed;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import org.junit.jupiter.api.Test;

class StoreDefaultsTest {
    @Test
    void defaultsAreRandomAndSafe() throws Exception {
        Store store = new Store("", "");
        assertThat(store.users).containsOnlyKeys("alice", "bob", "carol", "admin");
        assertThat(Store.ENCODER.matches("admin", store.users.get("admin").getPasswordHash())).isFalse();
        assertThat(Files.readString(store.docs.resolve("welcome.txt"))).contains("Public help text");
    }
}
