/*
 * HTTP API of the vulnerable build and plugin service.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a03.vuln;

import java.util.Base64;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SupplyController {
    public record ResolveRequest(String name) {}

    public record PluginUpload(String name, String version, String artifact_b64, String sha256, String signature_b64,
                               String key_id) {}

    private final Supply supply;

    public SupplyController(Supply supply) {
        this.supply = supply;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/dependencies/resolve")
    public ResponseEntity<?> resolve(@RequestBody ResolveRequest req) {
        try {
            return ResponseEntity.ok(supply.resolve(req.name()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(404).body(Map.of("detail", e.getMessage()));
        }
    }

    @PostMapping("/plugins")
    public ResponseEntity<?> upload(@RequestBody PluginUpload up) throws Exception {
        try {
            return ResponseEntity.ok(supply.install(up.name(), up.version(), Base64.getDecoder().decode(up.artifact_b64()), up.sha256()));
        } catch (IllegalStateException e) {
            return ResponseEntity.badRequest().body(Map.of("detail", e.getMessage()));
        }
    }

    @GetMapping("/plugins")
    public Map<String, Map<String, String>> plugins() {
        return supply.installed;
    }
}
