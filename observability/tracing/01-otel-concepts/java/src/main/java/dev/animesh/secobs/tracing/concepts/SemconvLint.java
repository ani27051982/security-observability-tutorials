/*
 * Flags attribute names the stable HTTP and database semantic conventions renamed, and process attributes on spans.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public final class SemconvLint {
    static final Map<String, String> RENAMES = Map.ofEntries(
            Map.entry("http.method", "http.request.method"),
            Map.entry("http.status_code", "http.response.status_code"),
            Map.entry("http.url", "url.full"),
            Map.entry("http.target", "url.path"),
            Map.entry("http.scheme", "url.scheme"),
            Map.entry("http.user_agent", "user_agent.original"),
            Map.entry("net.peer.name", "server.address"),
            Map.entry("net.peer.port", "server.port"),
            Map.entry("net.host.name", "server.address"),
            Map.entry("db.system", "db.system.name"),
            Map.entry("db.statement", "db.query.text"),
            Map.entry("db.operation", "db.operation.name"),
            Map.entry("db.name", "db.namespace"),
            Map.entry("deployment.environment", "deployment.environment.name"));
    static final Set<String> RESOURCE_ONLY = Set.of("service.name", "service.version", "service.namespace",
            "deployment.environment.name", "host.name", "telemetry.sdk.language");

    private SemconvLint() {
    }

    public static List<String> lint(Set<String> attributeKeys) {
        List<String> findings = new ArrayList<>();
        Set<String> sorted = new TreeSet<>(attributeKeys);
        for (String k : sorted) {
            if (RENAMES.containsKey(k)) {
                findings.add(k + " is deprecated, use " + RENAMES.get(k));
            }
        }
        for (String k : sorted) {
            if (RESOURCE_ONLY.contains(k)) {
                findings.add(k + " belongs on the Resource, not on a span");
            }
        }
        return findings;
    }
}
