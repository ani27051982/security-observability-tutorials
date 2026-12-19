/*
 * Dependency resolution and plugin install, the trusting way: the highest version on any index wins
 * (pip --extra-index-url, a Maven settings.xml with several repositories and a version range), and the
 * checksum that "verifies" an upload arrives with the upload.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a03.vuln;

import java.security.MessageDigest;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

@Component
public class Supply {
    public record Resolved(String name, String version, String index, String sha256) {}

    /** index -> package -> version -> sha256; filled by configuration (in the tests: by the test). */
    public final Map<String, Map<String, Map<String, String>>> catalog = new LinkedHashMap<>();
    public final Map<String, Map<String, String>> installed = new ConcurrentHashMap<>();

    public static String normalize(String name) {
        return name.replaceAll("[-_.]+", "-").toLowerCase(Locale.ROOT);
    }

    public static int[] versionKey(String version) {
        return java.util.Arrays.stream(version.split("\\D+")).filter(s -> !s.isEmpty()).mapToInt(Integer::parseInt).toArray();
    }

    static final Comparator<String> VERSIONS = (a, b) -> java.util.Arrays.compare(versionKey(a), versionKey(b));

    public Resolved resolve(String requested) {
        String name = normalize(requested);
        return catalog.entrySet().stream()
                .flatMap(index -> index.getValue().getOrDefault(name, Map.of()).entrySet().stream()
                        .map(v -> new Resolved(name, v.getKey(), index.getKey(), v.getValue())))
                .max(Comparator.comparing(Resolved::version, VERSIONS)) // BUG: any index may win
                .orElseThrow(() -> new IllegalArgumentException(name + " is on no index"));
    }

    public static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    public Map<String, String> install(String name, String version, byte[] artifact, String claimedSha) throws Exception {
        if (!sha256(artifact).equals(claimedSha)) { // BUG: the hash came with the artifact
            throw new IllegalStateException("checksum mismatch");
        }
        installed.put(normalize(name), Map.of("version", version, "sha256", claimedSha));
        return Map.of("installed", normalize(name), "version", version);
    }
}
