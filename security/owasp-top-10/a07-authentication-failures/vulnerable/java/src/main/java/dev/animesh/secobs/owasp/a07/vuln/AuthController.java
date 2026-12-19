// The vulnerable login flow: enumeration, no throttling, session fixation, weak passwords, a skippable MFA step.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.vuln;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class AuthController {
    public record Credentials(String username, String password) {}
    public record MfaRequest(String code) {}
    record User(byte[] salt, byte[] hash, byte[] totpSecret) {}

    private final Map<String, User> users = new ConcurrentHashMap<>();
    private final Passwords passwords;
    private final Clock clock;

    public AuthController(Passwords passwords, Clock clock) {
        this.passwords = passwords;
        this.clock = clock;
        add("alice", "correct-horse-battery-staple-9");
        add("bob", "Password1");
    }

    private void add(String name, String password) {
        byte[] salt = Passwords.random(16);
        users.put(name, new User(salt, passwords.hash(password, salt), Passwords.random(20)));
    }

    public byte[] totpSecret(String user) {
        return users.get(user).totpSecret();
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/login")
    public Map<String, String> loginPage(HttpServletRequest request) {
        request.getSession(true);                                   // a session for every visitor
        return Map.of("form", "username, password");
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, String> register(@RequestBody Credentials c) {
        if (users.containsKey(c.username())) throw new ResponseStatusException(HttpStatus.CONFLICT, "username taken");
        add(c.username(), c.password());                            // "123456" is fine
        return Map.of("username", c.username());
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Credentials c, HttpServletRequest request) {
        User u = users.get(c.username());
        if (u == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such user");   // no hash computed
        if (!passwords.matches(c.password(), u.salt(), u.hash())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "wrong password");        // no counter
        }
        HttpSession session = request.getSession(true);             // same id the browser came with
        session.setAttribute("user", c.username());
        return Map.of("user", c.username(), "mfa_required", true);
    }

    @PostMapping("/mfa")
    public Map<String, Object> mfa(@RequestBody MfaRequest body, HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null || session.getAttribute("user") == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "log in first");
        String user = (String) session.getAttribute("user");
        if (body.code().equals(Totp.at(totpSecret(user), clock.instant().getEpochSecond()))) {   // equals(), unlimited tries
            session.setAttribute("mfa", true);
            return Map.of("mfa", true);
        }
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "wrong code");
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null || session.getAttribute("user") == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "not logged in");
        return Map.of("user", session.getAttribute("user"), "mfa", session.getAttribute("mfa") != null);  // reported, not required
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).headers(e.getHeaders()).body(Map.of("detail", String.valueOf(e.getReason())));
    }
}
