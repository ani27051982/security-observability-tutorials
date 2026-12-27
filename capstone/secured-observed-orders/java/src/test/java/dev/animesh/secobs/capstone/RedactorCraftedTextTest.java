/*
 * Crafted text costs the redactor about as much as ordinary text, and it redacts exactly what the slow, obvious
 * patterns redact.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RedactorCraftedTextTest {

    /** The slow versions start again at every character, which costs the square of the length. */
    static final Map<Pattern, Pattern> SLOW_TO_FAST = Map.of(
            Pattern.compile("(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*"), Redactor.JWT,
            Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"), Redactor.EMAIL);

    static long nanos(String piece) {
        String text = piece.repeat(32_000 / piece.length() + 1).substring(0, 32_000);
        long start = System.nanoTime();
        Redactor.text(text);
        return System.nanoTime() - start;
    }

    @ParameterizedTest
    @ValueSource(strings = {"a.", "a@a.", "eyJaaaaa-", "eyJaaaaa.", "bearer ", "1 1-"})
    void craftedTextCostsAboutAsMuchAsOrdinaryText(String piece) {
        long crafted = Long.MAX_VALUE;
        long ordinary = Long.MAX_VALUE;
        for (int i = 0; i < 10; i++) { // the first rounds also warm up the JIT
            crafted = Math.min(crafted, nanos(piece));
            ordinary = Math.min(ordinary, nanos("order o-17 for bob@example.com, "));
        }
        assertThat(crafted).as("%s: ordinary text takes %d ns", piece, ordinary).isLessThan(15 * ordinary);
    }

    @Test
    void redactsExactlyWhatTheSlowPatternsDo() {
        List<String> pieces = List.of("a", "Z", "7", ".", "-", "_", "+", "@", "@", ":", " ", "\u00e9", "jane.doe", "example.com",
                ".com", "a@b.co", "eyJ", "eyJabcde", ".abcde", ".eyJabcde", ".sig");
        Random random = new Random(20261227);
        SLOW_TO_FAST.forEach((slow, fast) -> {
            int found = 0;
            for (int i = 0; i < 20_000; i++) {
                StringBuilder text = new StringBuilder();
                for (int k = random.nextInt(2, 13); k > 0; k--) {
                    text.append(pieces.get(random.nextInt(pieces.size())));
                }
                List<String> expected = slow.matcher(text).results().map(m -> m.start() + "-" + m.end()).toList();
                found += expected.isEmpty() ? 0 : 1;
                assertThat(fast.matcher(text).results().filter(m -> m.group("secret") != null)
                        .map(m -> m.start("secret") + "-" + m.end("secret"))).as(text.toString()).containsExactlyElementsOf(expected);
            }
            assertThat(found).as(slow.pattern()).isGreaterThan(100);
        });
    }
}
