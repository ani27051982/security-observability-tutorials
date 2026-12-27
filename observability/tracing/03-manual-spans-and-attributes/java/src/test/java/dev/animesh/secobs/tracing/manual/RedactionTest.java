/*
 * Redaction rules, exporter plumbing and span limits.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.StatusData;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RedactionTest {
    @Test
    void rules() {
        assertThat(Redaction.redact("app.order.id", "4111111111111112").value()).isEqualTo("4111111111111112");
        assertThat(Redaction.redact("app.note", "card 4111 1111 1111 1111 ok"))
                .isEqualTo(new Redaction.Result("card [REDACTED:card_number] ok", List.of("card_number")));
        assertThat(Redaction.redact("http.request.header.authorization", "Bearer x").value()).isEqualTo("[REDACTED:key]");
        assertThat(Redaction.redact("t", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln").hits()).containsExactly("jwt");
        assertThat(Redaction.redact("t", "AKIAIOSFODNN7EXAMPLE").hits()).containsExactly("aws_key_id");
        assertThat(Redaction.redact("app.file", "ana@shop.example_2026 a@b.com.x@c.com")).isEqualTo(new Redaction.Result(
                "[REDACTED:email]_2026 [REDACTED:email][REDACTED:email]", List.of("email", "email", "email")));
        assertThat(Redaction.redact("app.note", "session-eyJhbGciOi.eyJzdWIi.c2ln user@host"))
                .isEqualTo(new Redaction.Result("session-[REDACTED:jwt] user@host", List.of("jwt")));
        assertThat(Redaction.redact("app.user", "jos\u00e9@shop.example, ana@b\u00fccher.example"))
                .isEqualTo(new Redaction.Result("[REDACTED:email], [REDACTED:email]", List.of("email", "email")));
        assertThat(Redaction.redact("url.query", "email=ana.b%40shop.example&page=2").value())
                .isEqualTo("email=[REDACTED:email]&page=2");
        assertThat(Redaction.redact("app.note", "4111 1111 1111 1111 12/27").value()).isEqualTo("[REDACTED:card_number] 12/27");
        assertThat(Redaction.redact("app.note", "4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1").value()).isEqualTo("[REDACTED:card_number]");
        assertThat(Redaction.redact("app.note", "2026-12-27-4111-1111-1111-1111-9").value())
                .isEqualTo("2026-12-27-[REDACTED:card_number]-9");
        assertThat(Redaction.redact("app.note", "4111111111111112 12/27").value()).isEqualTo("4111111111111112 12/27");
        assertThat(Redaction.luhn("4111111111111111")).isTrue();
    }

    static long nanos(String piece) {
        String text = piece.repeat(32_000 / piece.length() + 1).substring(0, 32_000);
        long start = System.nanoTime();
        Redaction.redact("app.note", text);
        return System.nanoTime() - start;
    }

    /** An exception message or a debug attribute can carry text the caller chose. */
    @ParameterizedTest
    @ValueSource(strings = {"a.", "a@a.", "a%40a.", "eyJaaaaa-", "eyJaaaaa.", "1 1-", "1234 "})
    void craftedTextCostsAboutAsMuchAsOrdinaryText(String piece) {
        long crafted = Long.MAX_VALUE;
        long ordinary = Long.MAX_VALUE;
        for (int i = 0; i < 10; i++) { // the first rounds also warm up the JIT
            crafted = Math.min(crafted, nanos(piece));
            ordinary = Math.min(ordinary, nanos("order o-17 for ana@shop.example, "));
        }
        assertThat(crafted).as("%s: ordinary text takes %d ns", piece, ordinary).isLessThan(15 * ordinary);
    }

    /** The first version of the two rules starts again at every character, at the cost of the square of the length. */
    @Test
    void findsExactlyWhatTheSlowRulesDo() {
        Map<String, Pattern> slow = Map.of(
                "jwt", Pattern.compile("eyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]+"),
                "email", Pattern.compile("LOCAL+@DOMAIN|LOCAL*?%40DOMAIN"
                        .replace("LOCAL", "[A-Za-z0-9._%+\\x{80}-\\x{10ffff}-]")
                        .replace("DOMAIN", "[A-Za-z0-9.\\x{80}-\\x{10ffff}-]+\\.[A-Za-z\\x{80}-\\x{10ffff}]{2,}")));
        List<String> pieces = List.of("a", "Z", "7", ".", "-", "_", "+", "%40", "@", "@", ":", " ", "\u00e9", "jane.doe", "example.com",
                ".com", "a@b.co", "eyJ", "eyJabcde", ".abcde", ".eyJabcde", ".sig");
        Random random = new Random(20261227);
        slow.forEach((name, reference) -> {
            int found = 0;
            for (int i = 0; i < 20_000; i++) {
                StringBuilder text = new StringBuilder();
                for (int k = random.nextInt(2, 13); k > 0; k--) {
                    text.append(pieces.get(random.nextInt(pieces.size())));
                }
                List<String> expected = reference.matcher(text).results().map(m -> m.start() + "-" + m.end()).toList();
                found += expected.isEmpty() ? 0 : 1;
                assertThat(Redaction.VALUE_RULES.get(name).matcher(text).results().filter(m -> m.group("secret") != null)
                        .map(m -> m.start("secret") + "-" + m.end("secret"))).as(text.toString())
                        .containsExactlyElementsOf(expected);
            }
            assertThat(found).as(name).isGreaterThan(100);
        });
    }

    @Test
    void exporterRedactsAndCountsAndDelegates() {
        InMemorySpanExporter inner = InMemorySpanExporter.create();
        RedactingSpanExporter redactor = new RedactingSpanExporter(inner);
        SdkTracerProvider provider = TelemetryConfig.provider(redactor);
        Span s = provider.get("t").spanBuilder("x").setAttribute("cvv", 123L).setAttribute("n", 7L)
                .setAttribute("app.note", "mail ana@shop.example")
                .setAttribute(AttributeKey.stringArrayKey("app.list"), List.of("a@b.example", "x")).startSpan();
        s.setStatus(StatusCode.ERROR, "declined for ana@shop.example");
        s.end();
        var exported = inner.getFinishedSpanItems().get(0).getAttributes();
        assertThat(exported.get(AttributeKey.stringKey("cvv"))).isEqualTo("[REDACTED:key]");
        assertThat(exported.get(AttributeKey.longKey("n"))).isEqualTo(7L);
        assertThat(exported.get(AttributeKey.stringArrayKey("app.list"))).containsExactly("[REDACTED:email]", "x");
        assertThat(inner.getFinishedSpanItems().get(0).getStatus())
                .isEqualTo(StatusData.create(StatusCode.ERROR, "declined for [REDACTED:email]"));
        assertThat(redactor.hits()).containsEntry("key", 1).containsEntry("email", 3);
        assertThat(redactor.flush().isSuccess()).isTrue();
        provider.close();
        TelemetryConfig config = new TelemetryConfig();
        assertThat(config.spanExporter("http://127.0.0.1:1").getClass().getSimpleName()).isEqualTo("OtlpHttpSpanExporter");
        try (SdkTracerProvider p = config.tracerProvider(config.spanExporter(""), false)) {
            assertThat(config.tracer(p)).isNotNull();
        }
    }

    @Test
    void limitsTruncateAndDrop() {
        InMemorySpanExporter exp = InMemorySpanExporter.create();
        SdkTracerProvider provider = TelemetryConfig.provider(new RedactingSpanExporter(exp));
        Span s = provider.get("t").spanBuilder("big").setAttribute("app.request.body", "x".repeat(10_000)).startSpan();
        for (int i = 0; i < 40; i++) {
            s.setAttribute("app.extra." + i, (long) i);
        }
        s.end();
        var data = exp.getFinishedSpanItems().get(0);
        assertThat(data.getAttributes().get(AttributeKey.stringKey("app.request.body"))).hasSize(256);
        assertThat(data.getAttributes().size()).isEqualTo(32);
        assertThat(data.getTotalAttributeCount()).isEqualTo(41);
        assertThat(PaymentsController.brand("3")).isEqualTo("other");
    }

    /** Cut first, the end of the value would hold half a secret, and no rule knows half a secret. */
    @ParameterizedTest
    @ValueSource(strings = {"4111 1111 1111 1111", "ana.maria@shop.example", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln"})
    void aValueIsCutAfterItWasRedacted(String secret) {
        InMemorySpanExporter exp = InMemorySpanExporter.create();
        SdkTracerProvider provider = TelemetryConfig.provider(new RedactingSpanExporter(exp));
        AttributeKey<String> body = AttributeKey.stringKey("app.request.body");
        provider.get("t").spanBuilder("big").setAttribute(body, "x".repeat(241) + " " + secret).startSpan().end();
        assertThat(exp.getFinishedSpanItems().get(0).getAttributes().get(body)).hasSize(256)
                .doesNotContain(secret.substring(0, 14));
    }
}
