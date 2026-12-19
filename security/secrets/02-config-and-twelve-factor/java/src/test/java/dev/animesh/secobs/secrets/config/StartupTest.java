/*
 * Starting the app with missing, short, or file-based secrets: it refuses without printing any value.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import dev.animesh.secobs.secrets.naive.NaiveApplication;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ConfigurableApplicationContext;

@ExtendWith(OutputCaptureExtension.class)
class StartupTest {

    static ConfigurableApplicationContext start(Class<?> app, String... args) {
        return new SpringApplicationBuilder(app).web(WebApplicationType.NONE).run(args);
    }

    @Test
    void refusesToStartWithoutASecret(CapturedOutput output) {
        String password = "pw-" + UUID.randomUUID();
        assertThatThrownBy(() -> start(OrdersApplication.class, "--orders.db-password=" + password,
                "--ORDERS_SECRETS_DIR=/nonexistent/"))
                .hasStackTraceContaining("paymentsApiKey");
        assertThat(output.getAll()).contains("APPLICATION FAILED TO START").doesNotContain(password);
    }

    @Test
    void aShortKeyIsRejectedWithoutEchoingIt(CapturedOutput output) {
        String shortKey = "k-" + UUID.randomUUID().toString().substring(0, 8);
        assertThatThrownBy(() -> start(OrdersApplication.class, "--orders.db-password=pw-" + UUID.randomUUID(),
                "--orders.payments-api-key=" + shortKey))
                .hasStackTraceContaining("must be at least 16 characters");
        assertThat(output.getAll()).doesNotContain(shortKey);
    }

    @Test
    void sizeValidationWouldHavePrintedTheKey(CapturedOutput output) {
        String shortKey = "k-" + UUID.randomUUID().toString().substring(0, 8);
        assertThatThrownBy(() -> start(NaiveApplication.class, "--naive.payments-api-key=" + shortKey));
        assertThat(output.getAll()).contains("Value: \"" + shortKey + "\"");
    }

    @Test
    void secretsFromAConfigTreeOfFiles(@TempDir Path dir) throws Exception {
        String password = "pw-" + UUID.randomUUID();
        Files.writeString(dir.resolve("orders.db-password"), password);
        Files.writeString(dir.resolve("orders.payments-api-key"), "pk-" + UUID.randomUUID());
        try (var ctx = start(OrdersApplication.class, "--ORDERS_SECRETS_DIR=" + dir + "/")) {
            OrdersSettings s = ctx.getBean(OrdersSettings.class);
            assertThat(s.dbPassword()).isEqualTo(password);
            assertThat(s.toString()).doesNotContain(password);
            assertThat(ctx.getEnvironment().getPropertySources().stream().map(p -> p.getName()))
                    .anyMatch(n -> n.contains("Config tree"));
        }
    }
}
