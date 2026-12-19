/*
 * HTTP API of the vulnerable account service; the same routes as the Python version.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a04.vuln;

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

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody Credentials c) throws Exception {
        if (a.users.putIfAbsent(c.email(), new String[] {Accounts.md5(c.password()), "user"}) != null) {
            return ResponseEntity.status(409).body(Map.of("detail", "exists"));
        }
        return ResponseEntity.status(201).body(Map.of("email", c.email()));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Credentials c) throws Exception {
        String[] user = a.users.get(c.email());
        if (user == null || !user[0].equals(Accounts.md5(c.password()))) {
            return ResponseEntity.status(401).body(Map.of("detail", "bad credentials"));
        }
        return ResponseEntity.ok(Map.of("profile", Accounts.encryptProfile(c.email(), user[1])));
    }

    @GetMapping("/me")
    public ResponseEntity<?> me(@RequestHeader("X-Profile") String token) {
        try {
            Map<String, String> p = Accounts.decryptProfile(token);
            return ResponseEntity.ok(Map.of("email", p.get("email"), "role", p.get("role")));
        } catch (Exception e) {
            return ResponseEntity.status(401).body(Map.of("detail", "invalid profile token"));
        }
    }

    @PostMapping("/invites")
    public Map<String, String> invite() {
        return Map.of("code", a.newToken());
    }

    @PostMapping("/password-reset")
    public Map<String, Boolean> reset(@RequestBody ResetRequest r) {
        if (a.users.containsKey(r.email())) {
            String token = a.newToken();
            a.resets.put(r.email(), token);
            a.outbox.add(Map.of("to", r.email(), "token", token));
        }
        return Map.of("sent", true);
    }

    @PostMapping("/password-reset/confirm")
    public ResponseEntity<?> confirm(@RequestBody ResetConfirm r) throws Exception {
        if (r.token() == null || !r.token().equals(a.resets.get(r.email()))) {
            return ResponseEntity.badRequest().body(Map.of("detail", "invalid token"));
        }
        a.resets.remove(r.email());
        a.users.get(r.email())[0] = Accounts.md5(r.new_password());
        return ResponseEntity.ok(Map.of("reset", r.email()));
    }
}
