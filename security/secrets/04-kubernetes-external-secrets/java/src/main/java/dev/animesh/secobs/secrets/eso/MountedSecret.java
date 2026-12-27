/*
 * A Secret volume read the way the kubelet writes it: ..data is a symlink to the current version folder,
 * swapped atomically; reload every key together when it moves.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.eso;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

public class MountedSecret {

    private final Path folder;
    private volatile String version;
    private volatile Map<String, String> values = Map.of();
    private int reloads;

    public MountedSecret(Path folder) {
        this.folder = folder;
        refresh();
    }

    String currentVersion() throws IOException {
        Path data = folder.resolve("..data");
        return Files.isSymbolicLink(data) ? Files.readSymbolicLink(data).toString() : "plain-files";
    }

    /** Reload all keys if the version changed; true when it did. */
    public synchronized boolean refresh() {
        try {
            return reload();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private boolean reload() throws IOException {
        String v = currentVersion();
        if (v.equals(version)) {
            return false;
        }
        Path base = v.equals("plain-files") ? folder : folder.resolve("..data");
        Map<String, String> read = new TreeMap<>();
        try (Stream<Path> files = Files.list(base)) {
            for (Path p : files.filter(Files::isRegularFile).filter(p -> !p.getFileName().toString().startsWith("."))
                    .toList()) {
                read.put(p.getFileName().toString(), Files.readString(p, StandardCharsets.UTF_8));
            }
        }
        if (!currentVersion().equals(v)) {
            return false; // swapped while reading: the next refresh reads the new version whole
        }
        version = v;
        values = Map.copyOf(read);
        reloads++;
        return true;
    }

    /** Every key of one version. Take values that belong together from one snapshot, not from two get() calls. */
    public Map<String, String> snapshot() {
        return values;
    }

    public String get(String key) {
        return values.get(key);
    }

    public String version() {
        return version;
    }

    public int reloads() {
        return reloads;
    }

    /** Safe to log or expose: tells two versions apart without revealing the value. */
    public String fingerprint(String key) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(values.get(key).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d).substring(0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
