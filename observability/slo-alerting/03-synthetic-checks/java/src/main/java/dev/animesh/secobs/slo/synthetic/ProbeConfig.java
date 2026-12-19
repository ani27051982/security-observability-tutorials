/*
 * probes.yaml: modules say how to probe, checks say what; ${TARGET} becomes the app's base URL.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public record ProbeConfig(double intervalS, Map<String, Map<String, Object>> modules, List<Check> checks) {

    public record Check(String name, String module, String url, String bodyMustContain) { }

    public Check check(String name) {
        return checks.stream().filter(c -> c.name().equals(name)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("unknown check " + name));
    }

    @SuppressWarnings("unchecked")
    public static ProbeConfig load(Path file, String target) throws IOException {
        Map<String, Object> doc;
        try (InputStream in = Files.newInputStream(file)) {
            doc = new Yaml(new SafeConstructor(new LoaderOptions())).load(in);
        }
        Map<String, Map<String, Object>> modules = (Map<String, Map<String, Object>>) doc.get("modules");
        String base = target.endsWith("/") ? target.substring(0, target.length() - 1) : target;
        List<Check> checks = new ArrayList<>();
        for (Map<String, Object> c : (List<Map<String, Object>>) doc.get("checks")) {
            if (!modules.containsKey((String) c.get("module"))) {
                throw new IllegalArgumentException("check " + c.get("name") + " uses unknown module " + c.get("module"));
            }
            checks.add(new Check((String) c.get("name"), (String) c.get("module"),
                    ((String) c.get("url")).replace("${TARGET}", base), (String) c.get("body_must_contain")));
        }
        return new ProbeConfig(((Number) doc.getOrDefault("interval_s", 15)).doubleValue(), modules, List.copyOf(checks));
    }
}
