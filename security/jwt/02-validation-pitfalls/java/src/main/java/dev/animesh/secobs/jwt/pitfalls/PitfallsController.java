// HTTP: the same bearer token checked by the naive (SQL keys), naive (file keys) and strict validators.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.pitfalls;

import java.nio.file.Files;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PitfallsController {
    private final Lab lab;

    public PitfallsController() throws Exception {
        this.lab = new Lab(() -> System.currentTimeMillis() / 1000);
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @GetMapping(value = "/.well-known/public.pem", produces = MediaType.TEXT_PLAIN_VALUE)
    public String publicPem() {
        return lab.publicPem;
    }

    @GetMapping(value = "/static/robots.txt", produces = MediaType.TEXT_PLAIN_VALUE)
    public String robots() throws java.io.IOException {
        return Files.readString(lab.root.resolve("public/robots.txt"));
    }

    @PostMapping("/token")
    public Map<String, String> token(@RequestBody Map<String, String> body) throws Exception {
        return Map.of("access_token", lab.issue(body.get("sub")));
    }

    @GetMapping("/naive/me")
    public ResponseEntity<Map<String, Object>> naiveSql(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        return naive(lab.naiveSql, auth);
    }

    @GetMapping("/naive-files/me")
    public ResponseEntity<Map<String, Object>> naiveFiles(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        return naive(lab.naiveFiles, auth);
    }

    private ResponseEntity<Map<String, Object>> naive(NaiveValidator v, String auth) {
        try {
            Map<String, Object> claims = v.validate(auth.replaceFirst("^Bearer ", ""));
            return ResponseEntity.ok(Map.of("sub", String.valueOf(claims.get("sub")), "role", claims.getOrDefault("role", "user")));
        } catch (NaiveValidator.Rejected e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", e.getMessage()));
        }
    }

    @GetMapping("/strict/me")
    public ResponseEntity<Map<String, Object>> strict(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        try {
            var claims = lab.strict.validate(auth.replaceFirst("^Bearer ", ""));
            Object role = claims.getClaim("role");
            return ResponseEntity.ok(Map.of("sub", claims.getSubject(), "role", role == null ? "user" : role));
        } catch (StrictValidator.Rejected e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "rejected: " + e.getMessage()));
        }
    }
}
