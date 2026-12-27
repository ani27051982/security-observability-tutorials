// HTTP: sign-up and profile edits. /vulnerable binds the JSON onto the entity (Jackson sets every
// property it finds); /fixed reads the body as a map, rejects any key outside the allow-list with
// 422 naming it, validates the allowed ones and copies them by hand.
// Note: FAIL_ON_UNKNOWN_PROPERTIES is off by default in Jackson 3, so unknown keys are silently dropped;
// that hides probing. The explicit allow-list does not depend on that setting.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.massassign;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class AccountController {
    static final Set<String> SIGNUP_FIELDS = Set.of("email", "display_name");
    static final Set<String> PROFILE_FIELDS = Set.of("email", "display_name");
    static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+$");

    private final JsonMapper json = JsonMapper.builder().build();
    private final Map<Long, Account> accounts = new ConcurrentHashMap<>();
    private final Map<String, Long> tokens = new ConcurrentHashMap<>();
    private final AtomicLong ids = new AtomicLong();
    private final SecureRandom random = new SecureRandom();

    private Map<String, Object> issue(Account a) {
        accounts.put(a.getId(), a);
        byte[] b = new byte[24];
        random.nextBytes(b);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        tokens.put(token, a.getId());
        return Map.of("token", token, "account", a.view());
    }

    private Account me(String auth) {
        Long id = tokens.get(auth.replaceFirst("^Bearer ", ""));
        return id == null ? null : accounts.get(id);
    }

    private static ResponseEntity<Map<String, Object>> unauthorized() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "unauthenticated"));
    }

    /** The keys outside the allow-list, then the allowed values that fail validation. */
    static List<String> problems(Map<String, Object> body, Set<String> allowed, boolean required) {
        Set<String> out = new TreeSet<>(body.keySet());
        out.removeAll(allowed);
        for (String f : allowed) {
            if (!required && !body.containsKey(f)) {
                continue;   // left out is fine; a null is not, it would erase the stored value
            }
            boolean ok = body.get(f) instanceof String s
                    && (f.equals("email") ? s.length() <= 254 && EMAIL.matcher(s).matches() : s.length() <= 80 && !s.isBlank());
            if (!ok) {
                out.add(f);
            }
        }
        return List.copyOf(out);
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/vulnerable/signup")
    public Map<String, Object> vSignup(@RequestBody Account body) {
        if (body.getId() == 0) {
            body.setId(ids.incrementAndGet());
        }
        return issue(body);
    }

    @PatchMapping("/vulnerable/users/me")
    public ResponseEntity<Map<String, Object>> vUpdate(@RequestHeader(value = "Authorization", defaultValue = "") String auth,
                                                       @RequestBody Map<String, Object> body) {
        Account a = me(auth);
        if (a == null) {
            return unauthorized();
        }
        json.updateValue(a, body);
        return ResponseEntity.ok(a.view());
    }

    @PostMapping("/fixed/signup")
    public ResponseEntity<Map<String, Object>> fSignup(@RequestBody Map<String, Object> body) {
        List<String> bad = problems(body, SIGNUP_FIELDS, true);
        if (!bad.isEmpty()) {
            return ResponseEntity.unprocessableContent().body(Map.of("rejected_fields", bad));
        }
        Account a = new Account();
        a.setId(ids.incrementAndGet());
        a.setEmail((String) body.get("email"));
        a.setDisplayName((String) body.get("display_name"));
        return ResponseEntity.ok(issue(a));
    }

    @PatchMapping("/fixed/users/me")
    public ResponseEntity<Map<String, Object>> fUpdate(@RequestHeader(value = "Authorization", defaultValue = "") String auth,
                                                       @RequestBody Map<String, Object> body) {
        Account a = me(auth);
        if (a == null) {
            return unauthorized();
        }
        List<String> bad = problems(body, PROFILE_FIELDS, false);
        if (!bad.isEmpty()) {
            return ResponseEntity.unprocessableContent().body(Map.of("rejected_fields", bad));
        }
        if (body.containsKey("email")) {
            a.setEmail((String) body.get("email"));
        }
        if (body.containsKey("display_name")) {
            a.setDisplayName((String) body.get("display_name"));
        }
        return ResponseEntity.ok(a.view());
    }

    @GetMapping("/users/me")
    public ResponseEntity<Map<String, Object>> getMe(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        Account a = me(auth);
        return a == null ? unauthorized() : ResponseEntity.ok(a.view());
    }
}
