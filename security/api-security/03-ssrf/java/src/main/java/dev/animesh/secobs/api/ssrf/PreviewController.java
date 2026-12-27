// HTTP: POST /{vulnerable,naive,fixed}/preview {"url": ...}. lab.* properties configure the policy;
// lab.hosts and lab.public-nets exist only so tests can treat 127.0.0.2 as "the internet".
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ssrf;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.apache.hc.client5.http.DnsResolver;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PreviewController {
    @FunctionalInterface
    interface Fetch {
        Fetchers.Result run() throws Exception;
    }

    private static final System.Logger LOG = System.getLogger("api-ssrf");
    private final SsrfGuard.Policy policy;
    private final DnsResolver resolver;

    public PreviewController(@Value("${lab.allowed-hosts:cdn.example.com}") String hosts,
                             @Value("${lab.allowed-ports:80,443}") String ports, @Value("${lab.hosts:}") String labHosts,
                             @Value("${lab.public-nets:}") String publicNets) {
        List<SsrfGuard.Cidr> nets = split(publicNets).stream().map(SsrfGuard.Cidr::parse).toList();
        Set<Integer> portSet = split(ports).stream().map(Integer::parseInt).collect(Collectors.toSet());
        policy = new SsrfGuard.Policy(Set.copyOf(split(hosts)), portSet, nets, 3, 64 * 1024);
        Map<String, String> overrides = new HashMap<>();
        for (String pair : split(labHosts)) {
            String[] kv = pair.split("=", 2);
            overrides.put(kv[0], kv[1]);
        }
        resolver = SsrfGuard.guardedResolver(overrides, nets, SsrfGuard::system);
    }

    static List<String> split(String csv) {
        return Arrays.stream(csv.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    /** explain = false: the reason goes to the log; told to the caller it maps the internal network. */
    static ResponseEntity<Map<String, Object>> answer(Fetch fetch, boolean explain) {
        try {
            Fetchers.Result r = fetch.run();
            String body = new String(r.body(), StandardCharsets.UTF_8);
            return ResponseEntity.ok(Map.of("status", r.status(), "body", body.substring(0, Math.min(2048, body.length())),
                    "hops", r.hops()));
        } catch (SsrfGuard.Blocked e) {
            LOG.log(System.Logger.Level.WARNING, "preview refused: " + e.getMessage());
            return ResponseEntity.badRequest().body(Map.of("detail", explain ? "blocked: " + e.getMessage() : "this URL cannot be previewed"));
        } catch (Exception e) {
            LOG.log(System.Logger.Level.WARNING, "preview failed: " + e);
            return ResponseEntity.status(502).body(Map.of("detail", explain ? "upstream error: " + e.getClass().getSimpleName() : "upstream error"));
        }
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/vulnerable/preview")
    public ResponseEntity<Map<String, Object>> vulnerable(@RequestBody Map<String, String> body) {
        return answer(() -> Fetchers.vulnerable(body.get("url")), true);
    }

    @PostMapping("/naive/preview")
    public ResponseEntity<Map<String, Object>> naive(@RequestBody Map<String, String> body) {
        return answer(() -> Fetchers.naive(body.get("url")), true);
    }

    @PostMapping("/fixed/preview")
    public ResponseEntity<Map<String, Object>> fixed(@RequestBody Map<String, String> body) {
        return answer(() -> Fetchers.fixed(body.get("url"), policy, resolver), false);
    }
}
