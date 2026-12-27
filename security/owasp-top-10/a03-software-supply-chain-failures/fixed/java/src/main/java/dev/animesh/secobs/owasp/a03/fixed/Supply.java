/*
 * Dependency resolution and plugin install with routing, a hash-pinned lock, Ed25519 signatures
 * over {name, version, sha256}, rollback protection and a typosquat check.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a03.fixed;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
public class Supply {
    public record Resolved(String name, String version, String index, String sha256) {}

    public record Locked(String version, String sha256) {}

    /** A refusal with a machine-readable reason (typosquat, not_locked, missing, hash_mismatch, unsigned, ...). */
    public static class SupplyChainException extends RuntimeException {
        public final String code;

        public SupplyChainException(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    static final Pattern NAME = Pattern.compile("[A-Za-z0-9._-]+");                 // the characters PEP 508 allows
    static final Pattern RELEASE = Pattern.compile("[0-9]{1,9}(\\.[0-9]{1,9})*");  // a final release; 9 digits fit an int

    public final Map<String, Map<String, Map<String, String>>> catalog = new LinkedHashMap<>();
    public final Map<String, String> routes = new TreeMap<>();      // name prefix -> the one index allowed
    public final Map<String, Locked> lock = new TreeMap<>();
    public final Map<String, PublicKey> trustedKeys = new ConcurrentHashMap<>();
    public final Map<String, Map<String, String>> installed = new ConcurrentHashMap<>();
    public String defaultIndex = "pypi";

    public static String normalize(String name) {
        return name.replaceAll("[-_.]+", "-").toLowerCase(Locale.ROOT);
    }

    public static int[] versionKey(String version) {
        return Arrays.stream(version.split("\\.")).mapToInt(Integer::parseInt).toArray();
    }

    /** Damerau-Levenshtein, optimal string alignment: insert, delete, substitute, swap neighbours. */
    public static int editDistance(String a, String b) {
        int[][] d = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) {
            for (int j = 0; j <= b.length(); j++) {
                if (i == 0 || j == 0) {
                    d[i][j] = i + j;
                    continue;
                }
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                d[i][j] = Math.min(Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1), d[i - 1][j - 1] + cost);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) {
                    d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
                }
            }
        }
        return d[a.length()][b.length()];
    }

    public static Optional<String> typosquatOf(String name, Iterable<String> known) {
        String flat = name.replace("-", "");
        TreeSet<String> sorted = new TreeSet<>();
        known.forEach(sorted::add);
        for (String k : sorted) {
            boolean near = Math.abs(name.length() - k.length()) <= 2 && editDistance(name, k) <= 2; // no table for a huge name
            if (!k.equals(name) && (near || flat.equals(k.replace("-", "")))) {
                return Optional.of(k);
            }
        }
        return Optional.empty();
    }

    String indexFor(String name) {
        return routes.entrySet().stream().filter(r -> name.startsWith(r.getKey()))
                .max(Comparator.comparingInt(r -> r.getKey().length())).map(Map.Entry::getValue).orElse(defaultIndex);
    }

    public Resolved resolve(String requested) {
        String name = normalize(requested);
        Locked locked = lock.get(name);
        if (locked == null) {
            Optional<String> near = typosquatOf(name, lock.keySet());
            throw near.isPresent()
                    ? new SupplyChainException("typosquat", name + " is not locked and looks like " + near.get())
                    : new SupplyChainException("not_locked", name + " is not in the lockfile");
        }
        String index = indexFor(name);
        String offered = catalog.getOrDefault(index, Map.of()).getOrDefault(name, Map.of()).get(locked.version());
        if (offered == null) {
            throw new SupplyChainException("missing", name + "==" + locked.version() + " is not on " + index);
        }
        if (!offered.equals(locked.sha256())) {
            throw new SupplyChainException("hash_mismatch", name + "==" + locked.version() + " on " + index + " does not match the lockfile hash");
        }
        return new Resolved(name, locked.version(), index, offered);
    }

    public static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    /** The exact bytes a publisher signs; identical to Python's json.dumps(sort_keys=True, separators=(",", ":")). */
    public static byte[] signedPayload(String name, String version, String sha256) {
        return ("{\"name\":\"" + normalize(name) + "\",\"sha256\":\"" + sha256 + "\",\"version\":\"" + version + "\"}")
                .getBytes(StandardCharsets.UTF_8);
    }

    public Map<String, String> install(String rawName, String version, byte[] artifact, String signatureB64, String keyId)
            throws Exception {
        if (!NAME.matcher(rawName).matches()) {
            throw new SupplyChainException("bad_name", "a plugin name has only letters, digits, '.', '_' and '-'");
        }
        if (!RELEASE.matcher(version).matches()) { // 2.0.0-rc1 is older than 2.0.0, but its digits say newer
            throw new SupplyChainException("bad_version", "a plugin version is a plain release such as 2.0.0");
        }
        String name = normalize(rawName);
        String digest = sha256(artifact); // computed here, never taken from the upload
        if (signatureB64 == null || signatureB64.isBlank()) {
            throw new SupplyChainException("unsigned", name + " " + version + " has no signature");
        }
        PublicKey key = keyId == null ? null : trustedKeys.get(keyId);
        if (key == null) {
            throw new SupplyChainException("unknown_key", "key " + keyId + " is not trusted");
        }
        boolean valid;
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(signedPayload(name, version, digest));
            valid = verifier.verify(Base64.getDecoder().decode(signatureB64));
        } catch (SignatureException | IllegalArgumentException e) {
            valid = false;
        }
        if (!valid) {
            throw new SupplyChainException("bad_signature", "signature does not match " + name + " " + version);
        }
        installed.compute(name, (n, current) -> { // compare and write in one step: two uploads at once cannot roll back
            if (current != null && Arrays.compare(versionKey(version), versionKey(current.get("version"))) <= 0) {
                throw new SupplyChainException("rollback", n + " " + version + " is not newer than " + current.get("version"));
            }
            return Map.of("version", version, "sha256", digest, "key_id", keyId);
        });
        return Map.of("installed", name, "version", version);
    }
}
