// The fixed endpoints: every security decision leaves one structured event with actor, resource and request id.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.fixed;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.slf4j.event.Level;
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
    public record Credentials(String username, String password) {}
    static final Pattern UUID_RE = Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    final Map<String, String> users = new ConcurrentHashMap<>(Map.of(
            "alice", "correct-horse-battery-staple-9", "admin", "dev-only-not-a-secret", "bob", "plum-tractor-anvil-77"));
    private final SecurityEvents events;

    public LoggingController(SecurityEvents events) {
        this.events = events;
    }

    /** X-Request-ID if it is a UUID, otherwise a new one; echoed in the response. */
    static String requestId(HttpServletRequest req, HttpServletResponse res) {
        String given = req.getHeader("X-Request-ID");
        String id = given != null && UUID_RE.matcher(given.toLowerCase()).matches() ? given.toLowerCase() : UUID.randomUUID().toString();
        res.setHeader("X-Request-ID", id);
        return id;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestBody Credentials c, HttpServletRequest req, HttpServletResponse res) {
        String rid = requestId(req, res);
        String expected = users.getOrDefault(c.username(), "");
        boolean ok = MessageDigest.isEqual(c.password().getBytes(StandardCharsets.UTF_8), expected.getBytes(StandardCharsets.UTF_8))
                && users.containsKey(c.username());
        if (!ok) {
            events.loginFailed(rid, c.username(), req.getRemoteAddr());                 // no password field
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "invalid username or password");
        }
        events.loginSucceeded(rid, c.username(), req.getRemoteAddr());
        return Map.of("user", c.username());
    }

    @DeleteMapping("/admin/users/{name}")
    public Map<String, String> delete(@PathVariable String name, @RequestHeader("X-User") String actor,
                                      HttpServletRequest req, HttpServletResponse res) {
        String rid = requestId(req, res);
        if (!"admin".equals(actor)) {
            events.emit(Level.WARN, "authz_fail", rid, Map.of("user", actor, "resource", "/admin/users/" + name,
                    "action", "delete", "source_ip", req.getRemoteAddr()));
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "admins only");
        }
        if (users.remove(name) == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown user");
        events.emit(Level.INFO, "user_deleted", rid, Map.of("user", actor, "target", name, "source_ip", req.getRemoteAddr()));
        return Map.of("deleted", name);
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }
}
