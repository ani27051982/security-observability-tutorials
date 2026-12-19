// The account endpoint behind both policies: it reads a session cookie, which is what makes a CORS
// mistake a data leak. Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.headers;

import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AccountController {
    static final Map<String, Map<String, Object>> SESSIONS = Map.of("lab-session-alice",
            Map.of("email", "alice@example.test", "iban_last4", "4242", "balance_cents", 125_000));

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @GetMapping({"/vulnerable/account", "/fixed/account"})
    public ResponseEntity<Map<String, Object>> account(@CookieValue(value = "session", defaultValue = "") String session) {
        Map<String, Object> data = SESSIONS.get(session);
        return data == null ? ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "no session"))
                : ResponseEntity.ok(data);
    }
}
