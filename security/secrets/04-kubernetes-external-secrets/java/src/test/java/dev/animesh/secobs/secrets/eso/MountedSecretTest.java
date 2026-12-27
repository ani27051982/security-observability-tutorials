/*
 * MountedSecret against a simulated kubelet AtomicWriter, and the /secret-version endpoint.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.eso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MountedSecretTest {

    /** What the kubelet does: a new ..<timestamp> folder, then one atomic rename of the ..data symlink. */
    static void writeVersion(Path dir, Map<String, String> values, String stamp) throws IOException {
        Path real = Files.createDirectories(dir.resolve(".." + stamp));
        for (var e : values.entrySet()) {
            Files.writeString(real.resolve(e.getKey()), e.getValue());
        }
        Path tmp = dir.resolve("..data_tmp");
        Files.createSymbolicLink(tmp, real.getFileName());
        Files.move(tmp, dir.resolve("..data"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        for (String k : values.keySet()) {
            if (!Files.isSymbolicLink(dir.resolve(k))) {
                Files.createSymbolicLink(dir.resolve(k), Path.of("..data", k));
            }
        }
    }

    static Map<String, String> fresh() {
        return Map.of("db_password", "pw-" + UUID.randomUUID(), "payments_api_key", "pk-" + UUID.randomUUID());
    }

    @Test
    void reloadsOnlyWhenTheVersionMoves(@TempDir Path dir) throws IOException {
        Map<String, String> v1 = fresh();
        Map<String, String> v2 = fresh();
        writeVersion(dir, v1, "2026_12_19_10_00_00.1");
        MountedSecret m = new MountedSecret(dir);
        assertThat(m.get("db_password")).isEqualTo(v1.get("db_password"));
        assertThat(m.version()).isEqualTo("..2026_12_19_10_00_00.1");
        assertThat(m.refresh()).isFalse();
        String before = m.fingerprint("db_password");
        writeVersion(dir, v2, "2026_12_19_10_05_00.2");
        assertThat(m.get("db_password")).isEqualTo(v1.get("db_password"));
        assertThat(m.refresh()).isTrue();
        assertThat(m.get("payments_api_key")).isEqualTo(v2.get("payments_api_key"));
        assertThat(m.fingerprint("db_password")).isNotEqualTo(before).hasSize(12);
        assertThat(m.reloads()).isEqualTo(2);
    }

    @Test
    void aSnapshotKeepsValuesOfOneVersionTogether(@TempDir Path dir) throws IOException {
        Map<String, String> v1 = fresh();
        Map<String, String> v2 = fresh();
        writeVersion(dir, v1, "2026_12_19_10_00_00.1");
        MountedSecret m = new MountedSecret(dir);
        Map<String, String> s = m.snapshot();
        writeVersion(dir, v2, "2026_12_19_10_05_00.2");
        m.refresh(); // between two reads: two get() calls would return one key of v1 and one of v2
        assertThat(s).isEqualTo(v1);
        assertThat(m.snapshot()).isEqualTo(v2);
    }

    @Test
    void plainFilesWithoutTheKubeletLayout(@TempDir Path dir) throws IOException {
        Files.writeString(dir.resolve("db_password"), "x".repeat(20));
        Files.writeString(dir.resolve(".hidden"), "ignored");
        MountedSecret m = new MountedSecret(dir);
        assertThat(m.version()).isEqualTo("plain-files");
        assertThat(m.get(".hidden")).isNull();
    }

    @Test
    void aSwapDuringTheReadIsRetriedLater(@TempDir Path dir) throws IOException {
        writeVersion(dir, fresh(), "2026_12_19_10_00_00.1");
        String[] versions = {"..2026_12_19_10_05_00.2", "..2026_12_19_10_09_00.3"};
        int[] calls = {0};
        MountedSecret m = new MountedSecret(dir) {
            @Override
            String currentVersion() throws IOException {
                return calls[0] == 0 ? super.currentVersion() : versions[Math.min(calls[0]++ - 1, 1)];
            }
        };
        writeVersion(dir, fresh(), "2026_12_19_10_05_00.2");
        calls[0] = 1;
        assertThat(m.refresh()).isFalse();
        assertThat(m.version()).isEqualTo("..2026_12_19_10_00_00.1");
    }

    @Test
    void mainStartsTheApp(@TempDir Path dir) throws IOException {
        writeVersion(dir, fresh(), "2026_12_19_10_00_00.1");
        EsoApplication.main(new String[] {"--spring.main.web-application-type=none", "--orders.secret-dir=" + dir});
    }

    @Test
    void aMissingFolderFailsLoudly(@TempDir Path dir) {
        assertThatThrownBy(() -> new MountedSecret(dir.resolve("absent"))).isInstanceOf(UncheckedIOException.class);
    }
}
