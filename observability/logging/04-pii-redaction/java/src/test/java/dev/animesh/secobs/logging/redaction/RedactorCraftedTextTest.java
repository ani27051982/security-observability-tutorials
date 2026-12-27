/*
 * Crafted text costs about as much as ordinary text, and nothing gets through because it is long or oddly written.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.redaction;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class RedactorCraftedTextTest {

    static final Pattern OLD_EMAIL =
            Pattern.compile("\\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\\.[A-Za-z]{2,})\\b");

    /**
     * The three patterns written the slow and obvious way: the reference for "still masked". E-mail and URL are the versions
     * from before they were made linear; the JWT one had a word boundary in front, which session_eyJ... does not have.
     */
    static final Map<Pattern, Pattern> OLD_TO_NEW = Map.of(
            Pattern.compile("()eyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*"), Redactor.JWT,
            Pattern.compile("(?i)\\b([a-z][a-z0-9+.-]*://)[^\\s:/@]+:[^\\s@/]+@"), Redactor.URL_CREDENTIALS,
            OLD_EMAIL, Redactor.EMAIL);

    static final List<String> PIECES = List.of("a", "Z", "7", ".", "-", "_", "+", "%", "%40", "@", "@", ":", "://", "/", " ",
            "\u00e9", "x", "jane.doe", "example.com", ".com", "a@b.co", "eyJ", "eyJabcde", ".eyJabcde", ".sig", "https://", "u:pw@");

    static String grow(String piece, int n) {
        return piece.repeat(n / piece.length() + 1).substring(0, n);
    }

    static long nanos(String text) {
        long start = System.nanoTime();
        Redactor.redact(text);
        return System.nanoTime() - start;
    }

    /** Repeated pieces that make a backtracking pattern start again at every one of them. */
    @ParameterizedTest
    @ValueSource(strings = {"a.", "a@a.", "a%40a.", "eyJaaaaa-", "eyJaaaaa.", "bearer ", "a://a:", "?code=", "1 1-", "1234 "})
    void craftedTextCostsAboutAsMuchAsOrdinaryText(String piece) {
        String crafted = grow(piece, 32_000);
        String ordinary = grow("order o-17 shipped to Berlin, ", 32_000);
        long bestCrafted = Long.MAX_VALUE;
        long bestOrdinary = Long.MAX_VALUE;
        for (int i = 0; i < 10; i++) { // the first rounds also warm up the JIT
            bestCrafted = Math.min(bestCrafted, nanos(crafted));
            bestOrdinary = Math.min(bestOrdinary, nanos(ordinary));
        }
        assertThat(bestCrafted).as("%s: ordinary text takes %d ns", piece, bestOrdinary).isLessThan(15 * bestOrdinary);
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 64, 65, 255, 10_000})
    void noLengthHidesAValueFromThePatterns(int n) {
        String local = "Q".repeat(n);
        String segment = "Q".repeat(n + 5);
        assertThat(Redactor.redact("to z" + local + "@example.com")).isEqualTo("to z***@example.com");
        assertThat(Redactor.redact("jwt eyJ" + segment + ".eyJ" + segment + "." + local)).isEqualTo("jwt [REDACTED_JWT]");
        String scheme = "x".repeat(n) + "://";
        assertThat(Redactor.redact(scheme + local + ":" + local + "@db/orders")).isEqualTo(scheme + "[REDACTED]@db/orders");
        assertThat(Redactor.redact("Bearer " + local + "QQQQQQQQ")).isEqualTo("Bearer [REDACTED]");
    }

    /** A name, a digit or an underscore next to a value must not hide it; Redis URLs often have no user name. */
    @ParameterizedTest
    @CsvSource({"redis://:s3cret@cache:6379/0, redis://[REDACTED]@cache:6379/0",
            "db_url_postgresql://orders:dbpw@db/x, db_url_postgresql://[REDACTED]@db/x",
            "export jane@example.com_x.csv, export j***@example.com_x.csv", "jane@example.com1, j***@example.com1",
            "jane@example.com\u00e9, j***@example.com\u00e9",
            "session_eyJhbGciOiJI.eyJzdWIiOiJ1.c2ln, session_[REDACTED_JWT]"})
    void aValueGluedToOtherTextIsMaskedToo(String text, String expected) {
        assertThat(Redactor.redact(text)).isEqualTo(expected);
    }

    /** Letters outside ASCII, the encoded @ of a query string, a token alone in front of a host. */
    @ParameterizedTest
    @CsvSource({"jos\u00e9@example.com, j***@example.com", "\u5f20\u4f1f@example.com, \u5f20***@example.com",
            "jose\u0301@example.com, j***@example.com", "jane@ex\u00e4mple.de, j***@ex\u00e4mple.de",
            "jane@\u4f8b\u5b50.\u4e2d\u56fd, j***@\u4f8b\u5b50.\u4e2d\u56fd",
            "GET /search?email=jane.doe%40example.com&page=2, GET /search?email=j***%40example.com&page=2",
            "?to=a%40b.com%2Cjane%40c.com, ?to=a***%40c.com",
            "clone https://ghp_a1b2c3@github.com/o/r.git, clone https://[REDACTED]@github.com/o/r.git",
            "POST /token?client_secret=abc&refresh_token=def, POST /token?client_secret=[REDACTED]&refresh_token=[REDACTED]"})
    void otherWaysToWriteAValueAreMaskedToo(String text, String expected) {
        assertThat(Redactor.redact(text)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({"4111 1111 1111 1111 12/27, [CARD ****1111] 12/27", "4111111111111111 3 times, [CARD ****1111] 3 times",
            "2026 4111 1111 1111 1111 123, 2026 [CARD ****1111] 123",
            "7 5555555555554444 8 4111-1111-1111-1111, 7 [CARD ****4444] 8 [CARD ****1111]",
            "3782 822463 10005 0, [CARD ****0005] 0", "4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1, [CARD ****1111]",
            "1234567890123456 12/27, 1234567890123456 12/27",
            "\u5361\u53f74111111111111111, \u5361\u53f7[CARD ****1111]", "4111 1111 1111 1111 12a, [CARD ****1111] 12a", "order-4111111111111111, order-4111111111111111",
            "2026-12-19 10 20 30 40 50 60, 2026-12-19 10 20 30 40 50 60"})
    void aNumberNextToACardDoesNotHideIt(String text, String expected) {
        assertThat(Redactor.redact(text)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:3000/a@b", "https://example.com:443 for team@", "http://[::1]:8080/x", "a://b",
            "://:@x", "2026-12-19T10:00:00Z user@host", "install left-pad@1.3.0", "image@sha256:4bf92f35",
            "@dataclass(frozen=True)", "KeyJournal.append.eyJ", "ratio 3:1 @ 10:30", "a_b.com1", "std::vector<int> x@y"})
    void ordinaryTextWithTheSameCharactersStays(String text) {
        assertThat(Redactor.redact(text)).isEqualTo(text);
    }

    /** The positions a pattern hides: from the kept start (group 1) to the kept domain (OLD_EMAIL's group 2). */
    static TreeSet<Integer> masked(Pattern pattern, String text) {
        TreeSet<Integer> out = new TreeSet<>();
        Matcher m = pattern.matcher(text);
        while (m.find()) {
            for (int i = m.end(1); i < (pattern == OLD_EMAIL ? m.start(2) : m.end()); i++) {
                out.add(i);
            }
        }
        return out;
    }

    @Test
    void everythingTheBacktrackingPatternsMaskedIsStillMasked() {
        Random random = new Random(20261227);
        for (var pair : OLD_TO_NEW.entrySet()) {
            int hits = 0;
            for (int i = 0; i < 30_000; i++) {
                StringBuilder text = new StringBuilder();
                for (int k = random.nextInt(2, 15); k > 0; k--) {
                    text.append(PIECES.get(random.nextInt(PIECES.size())));
                }
                TreeSet<Integer> before = masked(pair.getKey(), text.toString());
                hits += before.isEmpty() ? 0 : 1;
                assertThat(masked(pair.getValue(), text.toString())).as(text.toString()).containsAll(before);
            }
            assertThat(hits).as(pair.getKey().pattern()).isGreaterThan(100);
        }
        assertThat(Redactor.redact("a@b.com.x@c.com")).isEqualTo("a***@b***@c.com");
        assertThat(Redactor.redact("token-eyJabcde.eyJabcde.sig")).isEqualTo("token-[REDACTED_JWT]");
        assertThat(Redactor.redact("-jane@example.com")).isEqualTo("-***@example.com");
    }

    /** Whatever stands directly before and after them, an address and a URL password do not survive. */
    @Test
    void noNeighbourHidesAValue() {
        Random random = new Random(20261227);
        for (int i = 0; i < 20_000; i++) {
            StringBuilder before = new StringBuilder();
            StringBuilder after = new StringBuilder();
            for (int k = random.nextInt(5); k > 0; k--) {
                before.append(PIECES.get(random.nextInt(PIECES.size())));
                after.append(PIECES.get(random.nextInt(PIECES.size())));
            }
            for (String value : List.of("SeCrEt@example.com", "redis://:SeCrEt@cache", "amqp://orders:SeCrEt@mq")) {
                String text = before + value + after;
                assertThat(Redactor.redact(text)).as(text).doesNotContain("SeCrEt");
            }
        }
    }
}
