// The vulnerable endpoints: concatenated log messages (CRLF injection), passwords in logs, silent 403s and admin actions.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.vuln;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class LoggingController {
    private static final Logger log = LoggerFactory.getLogger(LoggingController.class);
    public record Credentials(String username, String password) {}

    final Map<String, String> users = new ConcurrentHashMap<>(Map.of(
            "alice", "correct-horse-battery-staple-9", "admin", "dev-only-not-a-secret", "bob", "plum-tractor-anvil-77"));

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestBody Credentials c) {
        if (!c.password().equals(users.get(c.username()))) {
            log.info("login failed for " + c.username() + " (password=" + c.password() + ")");   // forged lines, leaked passwords
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "invalid username or password");
        }
        log.info("login succeeded for " + c.username());
        return Map.of("user", c.username());
    }

    @DeleteMapping("/admin/users/{name}")
    public Map<String, String> delete(@PathVariable String name, @RequestHeader("X-User") String actor) {
        if (!"admin".equals(actor)) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "admins only");   // not logged
        if (users.remove(name) == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown user");
        return Map.of("deleted", name);                                                                     // not logged
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }
}
