/*
 * Fail closed: the app does not start with no admin password, a known default, a short one, or a wildcard origin.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a02.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;

class StartupChecksTest {
    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"admin", "Admin", "changeme", "fifteen-chars-1"})
    void weakAdminPasswordsAreRefused(String password) {
        assertThatThrownBy(() -> Hardening.checkAdminPassword(password)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void aLongUniquePasswordPasses() {
        assertThat(Hardening.checkAdminPassword("sixteen-chars-ok")).hasSize(16);
    }

    @Test
    void wildcardOriginIsRefused() {
        assertThatThrownBy(() -> Hardening.checkOrigins("https://shop.example, *")).hasMessageContaining("wildcard");
        assertThat(Hardening.checkOrigins("https://a.example, ,https://b.example")).containsExactly("https://a.example", "https://b.example");
    }

    @Test
    void theApplicationDoesNotStartWithoutAnAdminPassword() {
        assertThatThrownBy(() -> new SpringApplicationBuilder(A02FixedApplication.class).properties("server.port=0").run())
                .rootCause().hasMessageContaining("there is no default");
    }
}
