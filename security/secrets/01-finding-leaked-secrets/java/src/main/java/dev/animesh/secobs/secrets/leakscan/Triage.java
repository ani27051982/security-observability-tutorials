/*
 * Group history findings by secret and mark the ones a scan of HEAD still sees; gate on accepted fingerprints.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.leakscan;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

public final class Triage {

    public record Exposure(String secret, String rule, List<String> files, List<String> commits, boolean live) {
        public String action() {
            return live ? "rotate now, then move it to the secret store and delete it from the code"
                    : "rotate now; it is still in history, so rewriting history alone does not help";
        }
    }

    private Triage() {
    }

    public static List<Exposure> triage(List<Finding> history, List<Finding> head) {
        Set<String> live = head.stream().map(Finding::secretSha256).collect(Collectors.toSet());
        Map<String, List<Finding>> grouped = new LinkedHashMap<>();
        history.forEach(f -> grouped.computeIfAbsent(f.secretSha256(), k -> new ArrayList<>()).add(f));
        List<Exposure> out = new ArrayList<>();
        grouped.forEach((secret, fs) -> out.add(new Exposure(secret, fs.get(0).rule(),
                List.copyOf(fs.stream().map(Finding::file).collect(Collectors.toCollection(TreeSet::new))),
                List.copyOf(fs.stream().map(Finding::commit).collect(Collectors.toCollection(TreeSet::new))),
                live.contains(secret))));
        out.sort(Comparator.comparing((Exposure e) -> !e.live()).thenComparing(Exposure::rule)
                .thenComparing(e -> String.join(",", e.files())));
        return out;
    }

    public static Set<String> readIgnore(Path path) throws IOException {
        if (!Files.exists(path)) {
            return Set.of();
        }
        return Files.readAllLines(path).stream().map(l -> l.split("#", 2)[0].strip()).filter(l -> !l.isEmpty())
                .collect(Collectors.toCollection(TreeSet::new));
    }

    public static List<Finding> gate(List<Finding> findings, Set<String> ignored) {
        return findings.stream().filter(f -> !ignored.contains(f.fingerprint())).toList();
    }
}
