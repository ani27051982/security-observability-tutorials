/*
 * Checks for the Compose stack before it starts (Java twin of collector_lgtm_stack/stack.py).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.collector.stack;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.yaml.snakeyaml.Yaml;

public final class StackLint {
    static final String DEMO_PASSWORD = "dev-only-not-a-secret";
    static final Pattern PINNED = Pattern.compile("(:v?\\d+\\.\\d+\\.\\d+[\\w.-]*|@sha256:[0-9a-f]{64})$");

    public record Link(String from, String kind, String to) {
    }

    private StackLint() {
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> load(Path path) throws IOException {
        return new Yaml().load(Files.readString(path));
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object o) {
        return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object o) {
        return o instanceof List<?> l ? (List<Object>) l : List.of();
    }

    public static List<String> lintCompose(Map<String, Object> compose, Path base) {
        List<String> findings = new ArrayList<>();
        new TreeMap<>(map(compose.get("services"))).forEach((name, raw) -> {
            Map<String, Object> svc = map(raw);
            String image = String.valueOf(svc.getOrDefault("image", ""));
            if (!PINNED.matcher(image).find()) {
                findings.add(name + ": image '" + image + "' is not pinned to a release tag");
            }
            for (Object port : list(svc.get("ports"))) {
                if (!String.valueOf(port).startsWith("127.0.0.1:")) {
                    findings.add(name + ": port '" + port + "' is published on every interface");
                }
            }
            for (Object vol : list(svc.get("volumes"))) {
                String src = String.valueOf(vol).split(":")[0];
                if (src.startsWith(".") && !Files.exists(base.resolve(src))) {
                    findings.add(name + ": mounted file " + src + " does not exist");
                }
            }
            Map<String, Object> env = map(svc.get("environment"));
            if (image.contains("grafana/grafana")) {
                if (!"false".equalsIgnoreCase(String.valueOf(env.getOrDefault("GF_AUTH_ANONYMOUS_ENABLED", "false")))) {
                    findings.add(name + ": anonymous access is enabled");
                }
                // With none set, Grafana's own default is admin / admin.
                if (!DEMO_PASSWORD.equals(env.get("GF_SECURITY_ADMIN_PASSWORD"))) {
                    findings.add(name + ": admin password is not the labelled demo value");
                }
            }
        });
        return findings;
    }

    public static List<Link> links(Map<String, Object> datasources) {
        List<Link> out = new ArrayList<>();
        for (Object raw : list(datasources.get("datasources"))) {
            Map<String, Object> ds = map(raw);
            String uid = String.valueOf(ds.get("uid"));
            Map<String, Object> data = map(ds.get("jsonData"));
            list(data.get("exemplarTraceIdDestinations")).forEach(e -> out.add(new Link(uid, "exemplar", String.valueOf(map(e).get("datasourceUid")))));
            for (String key : List.of("tracesToLogsV2", "tracesToMetrics", "serviceMap")) {
                if (data.containsKey(key)) {
                    out.add(new Link(uid, key, String.valueOf(map(data.get(key)).get("datasourceUid"))));
                }
            }
            list(data.get("derivedFields")).forEach(f -> out.add(new Link(uid, "derivedField", String.valueOf(map(f).get("datasourceUid")))));
        }
        return out;
    }

    public static List<String> lintDatasources(Map<String, Object> datasources) {
        Set<String> uids = list(datasources.get("datasources")).stream().map(d -> String.valueOf(map(d).get("uid")))
                .collect(Collectors.toSet());
        return links(datasources).stream().filter(l -> !uids.contains(l.to()))
                .map(l -> l.from() + ": " + l.kind() + " points at unknown datasource " + l.to()).toList();
    }

    public static List<String> lintCollectorTargets(Map<String, Object> collector, Map<String, Object> compose) {
        Set<String> services = map(compose.get("services")).keySet();
        List<String> findings = new ArrayList<>();
        new TreeMap<>(map(collector.get("exporters"))).forEach((name, cfg) -> {
            Object endpoint = map(cfg).get("endpoint");
            if (endpoint != null) {
                String e = String.valueOf(endpoint);
                String host = URI.create(e.contains("://") ? e : "http://" + e).getHost();
                if (!services.contains(host)) {
                    findings.add("exporter " + name + " sends to " + host + ", which is not a service in the stack");
                }
            }
        });
        return findings;
    }

    public static List<String> lintStack(Path base) throws IOException {
        Map<String, Object> compose = load(base.resolve("compose.yaml"));
        List<String> all = new ArrayList<>(lintCompose(compose, base));
        all.addAll(lintDatasources(load(base.resolve("configs/grafana/datasources.yaml"))));
        all.addAll(lintCollectorTargets(load(base.resolve("configs/otelcol.yaml")), compose));
        return all;
    }
}
