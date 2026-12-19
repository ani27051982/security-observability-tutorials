// A plugin updater that trusts a SHA-256 from the same server as the plugin, and ignores versions.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.vuln;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public final class Updater {
    public record Manifest(String name, int version, String sha256) {}

    private Updater() {}

    public static Path apply(Manifest m, byte[] artifact, Path dir, int installedVersion) throws IOException, NoSuchAlgorithmException {
        String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(artifact));
        if (!actual.equals(m.sha256())) throw new IllegalArgumentException("checksum mismatch");   // corruption only
        return Files.write(dir.resolve("plugin-" + m.version() + ".jar"), artifact);                 // no signature, no version check
    }
}
