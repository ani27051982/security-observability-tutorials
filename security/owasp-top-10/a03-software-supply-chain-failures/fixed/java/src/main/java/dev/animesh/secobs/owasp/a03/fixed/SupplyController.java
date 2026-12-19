/*
 * HTTP API of the fixed build and plugin service: refusals answer 422 with a reason and log a security_event.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a03.fixed;

import java.util.Base64;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SupplyController {
    static final Logger LOG = LoggerFactory.getLogger("owasp_a03_fixed.security");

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
    public Supply.Resolved resolve(@RequestBody ResolveRequest req) {
        return supply.resolve(req.name());
    }

    @PostMapping("/plugins")
    public ResponseEntity<?> upload(@RequestBody PluginUpload up) throws Exception {
        byte[] artifact;
        try {
            artifact = Base64.getDecoder().decode(up.artifact_b64());
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("detail", "artifact_b64 is not base64"));
        }
        return ResponseEntity.ok(supply.install(up.name(), up.version(), artifact, up.signature_b64(), up.key_id()));
    }

    @GetMapping("/plugins")
    public Map<String, Map<String, String>> plugins() {
        return supply.installed;
    }

    @ExceptionHandler(Supply.SupplyChainException.class)
    public ResponseEntity<?> refused(Supply.SupplyChainException e) {
        LOG.warn("{\"reason\": \"{}\", \"security_event\": \"supply_chain_refused\"}", e.code);
        return ResponseEntity.status(422).body(Map.of("detail", Map.of("reason", e.code, "detail", e.getMessage())));
    }
}
