/*
 * The running app shows the version and fingerprint of the mounted secret, and picks up a rotation.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.eso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class SecretControllerTest {

    static final Path DIR;

    static {
        try {
            DIR = Files.createTempDirectory("eso-secret");
            MountedSecretTest.writeVersion(DIR, MountedSecretTest.fresh(), "2026_12_19_10_00_00.1");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("orders.secret-dir", DIR::toString);
        r.add("orders.refresh-millis", () -> "100");
    }

    @Autowired
    MockMvc mvc;

    @Test
    void showsVersionAndPicksUpARotation() throws Exception {
        Map<String, String> next = MountedSecretTest.fresh();
        String first = mvc.perform(get("/secret-version")).andReturn().getResponse().getContentAsString();
        assertThat(first).contains("..2026_12_19_10_00_00.1").contains("db_password_sha256");
        MountedSecretTest.writeVersion(DIR, next, "2026_12_19_10_05_00.2");
        String later = first;
        for (int i = 0; i < 50 && !later.contains("10_05_00"); i++) {
            Thread.sleep(100);
            later = mvc.perform(get("/secret-version")).andReturn().getResponse().getContentAsString();
        }
        assertThat(later).contains("..2026_12_19_10_05_00.2").doesNotContain(next.get("db_password"));
    }
}
