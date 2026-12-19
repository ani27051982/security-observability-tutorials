/*
 * Parse gitleaks' JSON report into findings; the raw secret is hashed and dropped while parsing.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.leakscan;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public final class GitleaksReport {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private GitleaksReport() {
    }

    public static List<Finding> parse(String json, String root) {
        String prefix = root == null || root.isEmpty() ? "" : root.replaceAll("/+$", "") + "/";
        List<Finding> out = new ArrayList<>();
        for (JsonNode i : JSON.readTree(json)) {
            String file = i.get("File").asString();
            if (!prefix.isEmpty() && file.startsWith(prefix)) {
                file = file.substring(prefix.length());
            }
            out.add(new Finding(i.get("RuleID").asString(), file, i.get("StartLine").asInt(),
                    i.path("Commit").asString(""), i.get("Fingerprint").asString(), secretId(i.get("Secret").asString())));
        }
        out.sort(Comparator.comparing(Finding::file).thenComparing(Finding::line).thenComparing(Finding::rule)
                .thenComparing(Finding::commit));
        return out;
    }

    /** The first 16 hex digits of SHA-256: the same handle the Python version computes. */
    public static String secretId(String secret) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
