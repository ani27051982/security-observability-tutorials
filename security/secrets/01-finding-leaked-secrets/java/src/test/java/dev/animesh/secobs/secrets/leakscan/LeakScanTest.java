/*
 * Tests for the Java leak triage: parsing, hashing, live vs history-only, the ignore-file gate and the CLI.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.leakscan;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LeakScanTest {

    private static final SecureRandom RNG = new SecureRandom();

    /** A key in the orders format, generated per run: nothing key-shaped is stored in the repository. */
    static String ordersKey() {
        String alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
        StringBuilder sb = new StringBuilder("osk_" + "live_");
        for (int i = 0; i < 32; i++) {
            sb.append(alphabet.charAt(RNG.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    static String item(String rule, String file, int line, String commit, String secret) {
        return """
                {"RuleID":"%s","File":"%s","StartLine":%d,"Commit":"%s","Secret":"%s","Match":"%s","Fingerprint":"%s:%s:%s:%d"}"""
                .formatted(rule, file, line, commit, secret, secret, commit, file, rule, line);
    }

    @Test
    void parseHashesSecretsAndSortsFindings() {
        String key = ordersKey();
        String json = "[" + item("orders-service-key", "b.py", 3, "c2", key) + ","
                + item("github-pat", "a.env", 1, "c4", ordersKey()) + "]";
        List<Finding> found = GitleaksReport.parse(json, "");
        assertThat(found).extracting(Finding::file).containsExactly("a.env", "b.py");
        assertThat(found.get(1).secretSha256()).isEqualTo(GitleaksReport.secretId(key)).hasSize(16);
        assertThat(found.toString()).doesNotContain(key).contains("b.py:3 @c2");
    }

    @Test
    void dirScanPathsAreMadeRelative() {
        String json = "[{\"RuleID\":\"r\",\"File\":\"/tmp/repo/ci/x.env\",\"StartLine\":1,\"Secret\":\"s\",\"Fingerprint\":\"f\"}]";
        Finding f = GitleaksReport.parse(json, "/tmp/repo/").get(0);
        assertThat(f.file()).isEqualTo("ci/x.env");
        assertThat(f.commit()).isEmpty();
        assertThat(f.toString()).endsWith("(HEAD)");
        assertThat(GitleaksReport.parse(json, null).get(0).file()).isEqualTo("/tmp/repo/ci/x.env");
    }

    @Test
    void triageSeparatesLiveFromHistoryOnly() {
        String removed = ordersKey();
        String live = ordersKey();
        List<Finding> history = GitleaksReport.parse("[" + item("orders-service-key", "settings.py", 3, "c2", removed)
                + "," + item("orders-service-key", "smoke.sh", 1, "c2", removed) + ","
                + item("github-pat", "ci/release.env", 1, "c4", live) + "]", "");
        List<Finding> head = GitleaksReport.parse("[" + item("github-pat", "ci/release.env", 1, "", live) + "]", "");
        List<Triage.Exposure> exposures = Triage.triage(history, head);
        assertThat(exposures).extracting(Triage.Exposure::rule).containsExactly("github-pat", "orders-service-key");
        assertThat(exposures.get(0).live()).isTrue();
        assertThat(exposures.get(0).action()).contains("move it to the secret store");
        assertThat(exposures.get(1).files()).containsExactly("settings.py", "smoke.sh");
        assertThat(exposures.get(1).action()).contains("rewriting history alone does not help");
    }

    @Test
    void ignoreFileAcceptsFingerprints(@TempDir Path dir) throws Exception {
        Path ignore = dir.resolve(".gitleaksignore");
        Files.writeString(ignore, "# rotated 2026-01-05\nc2:smoke.sh:orders-service-key:1 # ok\n\n");
        Set<String> accepted = Triage.readIgnore(ignore);
        assertThat(accepted).containsExactly("c2:smoke.sh:orders-service-key:1");
        List<Finding> findings = GitleaksReport.parse("[" + item("orders-service-key", "smoke.sh", 1, "c2", ordersKey())
                + "," + item("github-pat", "x", 1, "c4", ordersKey()) + "]", "");
        assertThat(Triage.gate(findings, accepted)).extracting(Finding::rule).containsExactly("github-pat");
        assertThat(Triage.readIgnore(dir.resolve("none"))).isEmpty();
    }

    @Test
    void cliExitCodes(@TempDir Path dir) throws Exception {
        String key = ordersKey();
        Path history = Files.writeString(dir.resolve("h.json"), "[" + item("orders-service-key", "a.py", 1, "c1", key) + "]");
        Path head = Files.writeString(dir.resolve("d.json"), "[]");
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(buf, true, StandardCharsets.UTF_8);
        assertThat(LeakScanMain.run(new String[] {history.toString(), head.toString()}, out)).isEqualTo(1);
        assertThat(buf.toString(StandardCharsets.UTF_8)).contains("HISTORY").contains("1 secret(s) committed, 0 still in HEAD")
                .doesNotContain(key);
        Path ignore = Files.writeString(dir.resolve("ignore"), "c1:a.py:orders-service-key:1\n");
        assertThat(LeakScanMain.run(new String[] {history.toString(), head.toString(), ignore.toString()}, out)).isZero();
        assertThat(LeakScanMain.run(new String[] {}, out)).isEqualTo(2);
    }
}
