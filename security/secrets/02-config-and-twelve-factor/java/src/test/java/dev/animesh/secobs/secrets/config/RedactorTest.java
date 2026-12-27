/*
 * Redactor and Logback converter tests: registered values, key=value pairs, URLs, bearer tokens, exceptions.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeout;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxy;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RedactorTest {

    @AfterEach
    void clear() {
        Redactor.clear();
    }

    @Test
    void masksRegisteredValuesAndPatterns() {
        String pw = "pw-" + UUID.randomUUID();
        Redactor.register(pw, null, "abc");
        String out = Redactor.redact("url=postgresql://orders:" + pw + "@db/orders api_key=other-value "
                + "Authorization: Bearer eyJhbGciOi.x.y token: abc123 x=" + pw);
        assertThat(out).doesNotContain(pw).doesNotContain("other-value").doesNotContain("eyJhbGciOi")
                .doesNotContain("abc123").contains("postgresql://orders:[REDACTED]@db/orders")
                .contains("Bearer [REDACTED]");
        assertThat(Redactor.redact("nothing here")).isEqualTo("nothing here");
        assertThat(Redactor.redact(null)).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ORDERS_DB_PASSWORD=%s", "db_password=%s", "password=\"%s\"",
            "password=\"with \\\"quotes\\\" %s\"", "cut off: password=\"%s",
            "{\"user\": \"orders\", \"password\": \"%s\"}", "{'client_secret': 'two words %s'}", "token: Bearer %s",
            "redis://:%s@cache:6379/0", "clone https://%s@github.com/acme/orders.git"})
    void patternsCatchValuesNobodyRegistered(String line) {
        String pw = "pw-" + UUID.randomUUID();
        assertThat(Redactor.redact(line.formatted(pw))).doesNotContain(pw).contains(Redactor.MASK);
    }

    @Test
    void aLongPasswordInAUrlIsMaskedAndAUserNameBesideItStays() {
        String iamToken = "db:5432/?Action=connect&X-Amz-Security-Token=" + "A1b2".repeat(500); // AWS RDS IAM: over 1,000
        assertThat(Redactor.redact("postgresql://orders:" + iamToken + "@db/orders"))
                .isEqualTo("postgresql://orders:[REDACTED]@db/orders");
        assertThat(Redactor.redact("GET https://api.example/users/a@b?x=c@d"))
                .isEqualTo("GET https://api.example/users/a@b?x=c@d");
    }

    @ParameterizedTest
    @ValueSource(strings = {"://a:x", "://a:", "://a", "password", "password=\"", "password  ", "password=\"\\\\\\\\"})
    void redactingALongLineTakesLinearTime(String piece) {
        assertTimeout(Duration.ofSeconds(2), () -> Redactor.redact(piece.repeat(8000)));
        assertTimeout(Duration.ofSeconds(2), () -> Redactor.redact("password=\"" + "\\x".repeat(50_000)));
    }

    @Test
    void convertersRedactMessagesAndExceptions() {
        String pw = "pw-" + UUID.randomUUID();
        Redactor.register(pw);
        LoggerContext ctx = new LoggerContext();
        Logger logger = ctx.getLogger("t");
        LoggingEvent event = new LoggingEvent("t", logger, Level.WARN, "login with {}",
                new IllegalStateException("bad password " + pw), new Object[] {pw});
        RedactingMessageConverter msg = new RedactingMessageConverter();
        assertThat(msg.convert(event)).isEqualTo("login with [REDACTED]");
        RedactingThrowableConverter ex = new RedactingThrowableConverter();
        ex.setContext(ctx);
        ex.start();
        String trace = ex.convert(event);
        assertThat(trace).contains("IllegalStateException: bad password [REDACTED]").doesNotContain(pw);
        assertThat(event.getThrowableProxy()).isInstanceOf(ThrowableProxy.class);
    }

    @Test
    void settingsValidateTheKeyLengthWithoutTheValue() {
        assertThatThrownBy(() -> new OrdersSettings("h", "u", "p", "short-key"))
                .hasMessage("orders.payments-api-key must be at least 16 characters");
        assertThat(new OrdersSettings("h", "u", "p", null).paymentsApiKey()).isNull();
        assertThat(new OrdersSettings("h", "u", "p", " ").paymentsApiKey()).isBlank();
    }
}
