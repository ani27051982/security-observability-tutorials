/*
 * HTTP API of the fixed account service; the same routes as the Python version.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a04.fixed;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AccountsController {
    public record Credentials(String email, String password) {}

    public record ResetRequest(String email) {}

    public record ResetConfirm(String email, String token, String new_password) {}

    private final Accounts a;

    public AccountsController(Accounts accounts) {
        this.a = accounts;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    private static final ResponseEntity<?> TOO_LONG =
            ResponseEntity.status(422).body(Map.of("detail", "a password has at most 72 bytes"));

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody Credentials c) throws Exception {
        if (!Accounts.fitsBcrypt(c.password())) {
            return TOO_LONG;
        }
        if (a.users.putIfAbsent(c.email(), new String[] {Accounts.BCRYPT.encode(c.password()), "user"}) != null) {
            return ResponseEntity.status(409).body(Map.of("detail", "exists"));
        }
        return ResponseEntity.status(201).body(Map.of("email", c.email()));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Credentials c) throws Exception {
        String[] user = a.users.get(c.email());
        if (user == null || !Accounts.BCRYPT.matches(c.password(), user[0])) {
            return ResponseEntity.status(401).body(Map.of("detail", "bad credentials"));
        }
        return ResponseEntity.ok(Map.of("profile", a.encryptProfile(c.email(), user[1])));
    }

    @GetMapping("/me")
    public ResponseEntity<?> me(@RequestHeader("X-Profile") String token) {
        try {
            Map<String, Object> p = a.decryptProfile(token);
            return ResponseEntity.ok(Map.of("email", p.get("email"), "role", p.get("role")));
        } catch (Exception e) {
            return ResponseEntity.status(401).body(Map.of("detail", "invalid profile token"));
        }
    }

    @PostMapping("/invites")
    public Map<String, String> invite() {
        return Map.of("code", Accounts.token());
    }

    @PostMapping("/password-reset")
    public Map<String, Boolean> reset(@RequestBody ResetRequest r) throws Exception {
        if (a.users.containsKey(r.email())) {
            String token = Accounts.token();
            a.resets.put(r.email(), Accounts.digest(token)); // only the digest is stored
            a.outbox.add(Map.of("to", r.email(), "token", token));
        }
        return Map.of("sent", true);
    }

    @PostMapping("/password-reset/confirm")
    public ResponseEntity<?> confirm(@RequestBody ResetConfirm r) throws Exception {
        String stored = a.resets.get(r.email());
        if (stored == null || r.token() == null || !MessageDigest.isEqual(stored.getBytes(StandardCharsets.US_ASCII),
                Accounts.digest(r.token()).getBytes(StandardCharsets.US_ASCII))) {
            return ResponseEntity.badRequest().body(Map.of("detail", "invalid token"));
        }
        if (!Accounts.fitsBcrypt(r.new_password())) {
            return TOO_LONG; // before the token is used up
        }
        if (!a.resets.remove(r.email(), stored)) { // one request takes the token, a second one finds it gone
            return ResponseEntity.badRequest().body(Map.of("detail", "invalid token"));
        }
        a.users.get(r.email())[0] = Accounts.BCRYPT.encode(r.new_password());
        return ResponseEntity.ok(Map.of("reset", r.email()));
    }
}
