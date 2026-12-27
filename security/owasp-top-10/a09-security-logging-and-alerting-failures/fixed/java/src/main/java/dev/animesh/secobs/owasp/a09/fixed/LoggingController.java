// The fixed endpoints: every security decision leaves one structured event with actor, resource and request id.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.fixed;

import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.event.Level;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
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
    public record Credentials(String username, String password) {}

    final Map<String, String> users = new ConcurrentHashMap<>(Map.of(
            "alice", "correct-horse-battery-staple-9", "admin", "dev-only-not-a-secret", "bob", "plum-tractor-anvil-77"));
    private final SecurityEvents events;

    public LoggingController(SecurityEvents events) {
        this.events = events;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestBody Credentials c, HttpServletRequest req) {
        String rid = RequestIdFilter.requestId(req);
        if (c.username() == null || c.password() == null) {                             // decides nothing, so no event
            throw new ResponseStatusException(HttpStatusCode.valueOf(422), "username and password are required");
        }
        String expected = users.getOrDefault(c.username(), "");
        boolean ok = MessageDigest.isEqual(c.password().getBytes(StandardCharsets.UTF_8), expected.getBytes(StandardCharsets.UTF_8))
                && users.containsKey(c.username());
        if (!ok) {
            events.loginFailed(rid, c.username(), req.getRemoteAddr(), users.containsKey(c.username()));   // no password field
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "invalid username or password");
        }
        events.loginSucceeded(rid, c.username(), req.getRemoteAddr());
        return Map.of("user", c.username());
    }

    @DeleteMapping("/admin/users/{name}")
    public Map<String, String> delete(@PathVariable String name, @RequestHeader("X-User") String actor, HttpServletRequest req) {
        String rid = RequestIdFilter.requestId(req);
        if (!"admin".equals(actor)) {
            events.emit(Level.WARN, "authz_fail", rid, Map.of("user", actor, "resource", "/admin/users/" + name,
                    "action", "delete", "source_ip", req.getRemoteAddr()));
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "admins only");
        }
        if (users.remove(name) == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown user");
        events.forget(name);
        events.emit(Level.INFO, "user_deleted", rid, Map.of("user", actor, "target", name, "source_ip", req.getRemoteAddr()));
        return Map.of("deleted", name);
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }
}
