/*
 * The Java twin of collector_pipelines/lint.py: memory_limiter first, batch last, scrub before egress, no literal
 * credentials, TLS verification on, pprof/zpages on localhost, no unused components.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.collector.pipelines;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.Yaml;

public final class PipelineLint {
    static final Set<String> SCRUBBERS = Set.of("attributes", "redaction", "transform", "filter");
    static final Set<String> REWRITERS = Set.of("attributes", "redaction", "transform", "filter", "tail_sampling",
            "probabilistic_sampler", "resource");
    static final Set<String> LOCAL = Set.of("localhost", "127.0.0.1", "::1");
    static final Pattern ENV_REF = Pattern.compile("^((Bearer|Basic) )?\\$\\{(env:)?[A-Z0-9_]+}$");
    static final Pattern HOST = Pattern.compile("^(?:[a-zA-Z]+://)?(?:[^/@]*@)?(?:\\[([^\\]]*)]|([^/:]*))");
    static final Pattern SECRET_KEY = Pattern.compile("(?i)(authorization|api[-_]?key|token|password|secret)");
    static final List<String> SECTIONS = List.of("receivers", "processors", "exporters");

    private PipelineLint() {
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> load(Path path) throws IOException {
        Map<String, Object> cfg = new Yaml().load(Files.readString(path));
        return cfg == null ? Map.of() : cfg;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o) {
        return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    @SuppressWarnings("unchecked")
    static List<String> list(Object o) {
        return o instanceof List<?> l ? (List<String>) l : List.of();
    }

    static String type(String id) {
        return id.split("/", 2)[0];
    }

    static Map<String, Object> pipelines(Map<String, Object> cfg) {
        return map(map(cfg.get("service")).get("pipelines"));
    }

    public static List<String> render(Map<String, Object> cfg) {
        List<String> out = new ArrayList<>();
        pipelines(cfg).forEach((name, p) -> {
            StringBuilder sb = new StringBuilder(name + ": " + String.join(", ", list(map(p).get("receivers"))) + " -> ");
            list(map(p).get("processors")).forEach(x -> sb.append(x).append(" -> "));
            out.add(sb + String.join(", ", list(map(p).get("exporters"))));
        });
        return out;
    }

    static String host(String endpoint) {
        Matcher m = HOST.matcher(endpoint.replaceAll("\\$\\{[^}]*}", "envref"));
        String host = !m.find() ? "" : m.group(1) != null ? m.group(1) : m.group(2);
        return host.contains("envref") ? "${env}" : host.toLowerCase(Locale.ROOT);
    }

    public static boolean isExternal(Object endpoint) {
        if (!(endpoint instanceof String e) || e.isBlank()) {
            return false;
        }
        String h = host(e);
        return h.equals("${env}") || (!h.isEmpty() && !LOCAL.contains(h) && h.contains(".") && !h.endsWith(".svc")
                && !h.endsWith(".svc.cluster.local") && !h.endsWith(".internal"));
    }

    static void secrets(String id, String path, Object node, List<String> findings) {
        if (node instanceof Map<?, ?> m) {
            new TreeSet<>(map(m).keySet()).forEach(k -> secrets(id, path.isEmpty() ? k : path + "." + k, m.get(k), findings));
        } else if (node instanceof String s) {
            String last = path.substring(path.lastIndexOf('.') + 1);
            if (SECRET_KEY.matcher(last).find() && !ENV_REF.matcher(s.strip()).matches()) {
                findings.add(id + ": " + path + " holds a literal credential; use ${env:...}");
            }
        }
    }

    public static List<String> lint(Map<String, Object> cfg) {
        List<String> findings = new ArrayList<>();
        Map<String, Set<String>> used = new LinkedHashMap<>();
        SECTIONS.forEach(s -> used.put(s, new TreeSet<>()));
        Map<String, Object> exporters = map(cfg.get("exporters"));
        pipelines(cfg).forEach((name, raw) -> {
            Map<String, Object> p = map(raw);
            List<String> procs = list(p.get("processors"));
            SECTIONS.forEach(s -> used.get(s).addAll(list(p.get(s))));
            List<String> types = procs.stream().map(PipelineLint::type).toList();
            if (types.contains("memory_limiter") && !types.get(0).equals("memory_limiter")) {
                findings.add(name + ": memory_limiter must be the first processor, not " + procs.get(0));
            }
            if (!types.contains("memory_limiter")) {
                findings.add(name + ": no memory_limiter; a traffic spike becomes an out-of-memory kill");
            }
            int b = types.indexOf("batch");
            if (b >= 0) {
                List<String> late = procs.subList(b + 1, procs.size()).stream().filter(x -> REWRITERS.contains(type(x))).toList();
                if (!late.isEmpty()) {
                    findings.add(name + ": batch runs before " + String.join(", ", late));
                }
            }
            List<String> external = list(p.get("exporters")).stream()
                    .filter(e -> isExternal(map(exporters.get(e)).get("endpoint"))).toList();
            if (!external.isEmpty() && types.stream().noneMatch(SCRUBBERS::contains)) {
                findings.add(name + ": exports outside (" + String.join(", ", external) + ") with no processor that removes data");
            }
        });
        for (String section : SECTIONS) {
            for (String id : new TreeSet<>(map(cfg.get(section)).keySet())) {
                if (!used.get(section).contains(id)) {
                    findings.add(section.substring(0, section.length() - 1) + " " + id + " is defined but no pipeline uses it");
                }
            }
        }
        for (String section : List.of("exporters", "extensions", "receivers")) {
            for (String id : new TreeSet<>(map(cfg.get(section)).keySet())) {
                Map<String, Object> conf = map(map(cfg.get(section)).get(id));
                secrets(id, "", conf, findings);
                Map<String, Object> tls = map(conf.get("tls"));
                boolean off = Boolean.TRUE.equals(tls.get("insecure_skip_verify")) || Boolean.TRUE.equals(tls.get("insecure"));
                if (off && isExternal(conf.get("endpoint"))) {
                    findings.add(id + ": TLS verification is off for " + conf.get("endpoint"));
                }
            }
        }
        for (String id : new TreeSet<>(map(cfg.get("extensions")).keySet())) {
            Object endpoint = map(map(cfg.get("extensions")).get(id)).getOrDefault("endpoint", "localhost");
            if (Set.of("pprof", "zpages").contains(type(id)) && !LOCAL.contains(host(String.valueOf(endpoint)))) {
                findings.add(id + ": listens on " + endpoint + "; bind it to 127.0.0.1");
            }
        }
        return findings;
    }
}
