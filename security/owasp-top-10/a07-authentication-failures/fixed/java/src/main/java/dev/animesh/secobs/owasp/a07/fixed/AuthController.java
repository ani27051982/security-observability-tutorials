// The fixed login flow: generic errors, lockout and throttling, constant work for unknown users,
// a new session id at every privilege change, a password policy, and an MFA step that is enforced
// and limited per user as well as per session.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.fixed;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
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

    static final class User {
        final byte[] salt;
        final byte[] hash;
        final byte[] totpSecret;
        long lastTotpStep = -1;

        User(byte[] salt, byte[] hash, byte[] totpSecret) {
            this.salt = salt;
            this.hash = hash;
            this.totpSecret = totpSecret;
        }
    }

    static final String GENERIC = "invalid username or password";
    static final int MAX_USERNAME = 128;                                // names are kept in LoginThrottle even if they do not exist
    static final int MAX_MFA_ATTEMPTS = 5;                              // per session; per user: LoginThrottle
    static final Set<String> COMMON = load();

    private final Map<String, User> users = new ConcurrentHashMap<>();
    private final Passwords passwords;
    private final LoginThrottle throttle;
    private final Clock clock;
    private final byte[] dummySalt = Passwords.random(16);
    private final byte[] dummyHash;

    public AuthController(Passwords passwords, LoginThrottle throttle, Clock clock) {
        this.passwords = passwords;
        this.throttle = throttle;
        this.clock = clock;
        this.dummyHash = passwords.hash("no-such-user-" + System.nanoTime(), dummySalt);
        add("alice", "correct-horse-battery-staple-9");
        add("bob", "Password1");                                        // an account older than the policy
    }

    private static Set<String> load() {
        try {
            String text = new ClassPathResource("common-passwords.txt").getContentAsString(StandardCharsets.UTF_8);
            return Set.of(text.strip().split("\\s+"));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static ResponseStatusException unprocessable(String reason) {
        return new ResponseStatusException(HttpStatusCode.valueOf(422), reason);
    }

    /** JSON leaves a missing field null. That is the caller's mistake (4xx), not a NullPointerException (500). */
    private static void check(Credentials c) {
        if (c.username() == null || c.password() == null) throw unprocessable("username and password are required");
        if (c.username().length() > MAX_USERNAME) throw unprocessable("username must be at most 128 characters");
    }

    static String passwordProblem(String username, String password) {
        if (password.length() < 12 || password.length() > 128) return "password must be 12 to 128 characters";
        if (COMMON.contains(password) || COMMON.contains(password.toLowerCase(Locale.ROOT))) return "password is on a list of common passwords";
        if (password.toLowerCase(Locale.ROOT).contains(username.toLowerCase(Locale.ROOT))) return "password must not contain the username";
        return null;
    }

    /** False when the name is taken, also when another request took it while this one was hashing. */
    private boolean add(String name, String password) {
        byte[] salt = Passwords.random(16);
        return users.putIfAbsent(name, new User(salt, passwords.hash(password, salt), Passwords.random(20))) == null;
    }

    public byte[] totpSecret(String user) {
        return users.get(user).totpSecret;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/login")
    public Map<String, String> loginPage() {
        return Map.of("form", "username, password");                    // no session before authentication
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, String> register(@RequestBody Credentials c) {
        check(c);
        String problem = passwordProblem(c.username(), c.password());
        if (problem != null) throw unprocessable(problem);
        if (users.containsKey(c.username()) || !add(c.username(), c.password())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "username taken");
        }
        return Map.of("username", c.username());
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody Credentials c, HttpServletRequest request) {
        check(c);
        var wait = throttle.attempt(c.username(), request.getRemoteAddr());
        if (wait.isPresent()) return tooMany("too many attempts", wait.getAsLong());
        User u = users.get(c.username());
        boolean ok = passwords.matches(c.password(), u != null ? u.salt : dummySalt, u != null ? u.hash : dummyHash) && u != null;
        if (!ok) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, GENERIC);
        throttle.succeeded(c.username(), request.getRemoteAddr());      // the password count only: wrong codes stay counted
        HttpSession old = request.getSession(false);
        if (old != null) old.invalidate();                              // whatever session the browser brought is gone
        HttpSession session = request.getSession(true);
        session.setAttribute("user", c.username());
        session.setAttribute("stage", "mfa_pending");
        session.setAttribute("mfaAttempts", 0);
        return ResponseEntity.ok(Map.of("user", c.username(), "mfa_required", true));
    }

    private static ResponseEntity<Map<String, Object>> tooMany(String detail, long seconds) {
        return ResponseEntity.status(429).header(HttpHeaders.RETRY_AFTER, String.valueOf(seconds)).body(Map.of("detail", detail));
    }

    /** The user whose password this session has passed, or null when there is no code to ask for. */
    private static String pendingUser(HttpSession session) {
        try {
            return session != null && "mfa_pending".equals(session.getAttribute("stage")) ? (String) session.getAttribute("user") : null;
        } catch (IllegalStateException e) {                             // another request has just ended this session
            return null;
        }
    }

    @PostMapping("/mfa")
    public ResponseEntity<Map<String, Object>> mfa(@RequestBody MfaRequest body, HttpServletRequest request) {
        if (body.code() == null) throw unprocessable("code is required");
        HttpSession session = request.getSession(false);
        String name = pendingUser(session);
        if (name == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "log in first");
        User u = users.get(name);
        byte[] given = body.code().getBytes(StandardCharsets.UTF_8);
        synchronized (u) {                                              // check, compare and count in one step per user
            if (pendingUser(session) == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "log in first");
            var wait = throttle.codeRetryAfter(name);
            if (wait.isPresent()) return tooMany("too many wrong codes", wait.getAsLong());   // even for a right guess
            long now = clock.instant().getEpochSecond() / 30;
            for (long step = now - 1; step <= now + 1; step++) {
                byte[] expected = Totp.code(u.totpSecret, step, 6).getBytes(StandardCharsets.UTF_8);
                if (step > u.lastTotpStep && MessageDigest.isEqual(given, expected)) {   // constant time
                    u.lastTotpStep = step;                                               // no replay
                    throttle.rightCode(name);
                    session.setAttribute("stage", "authenticated");
                    request.changeSessionId();                                           // new id, same attributes
                    return ResponseEntity.ok(Map.of("mfa", true));
                }
            }
            throttle.wrongCode(name);
            int attempts = (Integer) session.getAttribute("mfaAttempts") + 1;
            session.setAttribute("mfaAttempts", attempts);
            if (attempts >= MAX_MFA_ATTEMPTS) {
                session.invalidate();
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "too many wrong codes, log in again");
            }
        }
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "wrong code");
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null || !"authenticated".equals(session.getAttribute("stage"))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "not logged in");
        }
        return Map.of("user", session.getAttribute("user"), "mfa", true);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) session.invalidate();
        return ResponseEntity.noContent().build();
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }
}
