// HTTP: the same login, logout and ban, once with a session cookie and once with a JWT.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.sessions;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.IntStream;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SessionsController {
    private final SessionStore store = new SessionStore(() -> System.currentTimeMillis() / 1000, 1800, 8 * 3600);
    private final JwtAuth auth;
    private final Set<String> banned = ConcurrentHashMap.newKeySet();

    public SessionsController() throws JOSEException {
        auth = new JwtAuth(() -> System.currentTimeMillis() / 1000, 900);
    }

    static List<String> permissions(int n) {
        String[] resources = {"orders", "invoices", "customers", "shipments", "refunds"};
        String[] actions = {"read", "write", "approve", "export"};
        return IntStream.range(0, n).mapToObj(i -> resources[i % 5] + ":" + actions[(i / 5) % 4] + ":region-"
                + String.format("%02d", i / 20)).toList();
    }

    private static int count(Map<String, Object> body) {
        return body.get("permissions") instanceof Number n ? n.intValue() : 0;
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @PostMapping("/session/login")
    public ResponseEntity<Map<String, Object>> sessionLogin(@RequestBody Map<String, Object> body) {
        String sid = store.create(String.valueOf(body.get("sub")), permissions(count(body)));
        ResponseCookie cookie = ResponseCookie.from("sid", sid).httpOnly(true).secure(true).sameSite("Lax").path("/").build();
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie.toString()).body(Map.of("sub", body.get("sub")));
    }

    @GetMapping("/session/me")
    public ResponseEntity<Map<String, Object>> sessionMe(@CookieValue(value = "sid", required = false) String sid) {
        SessionStore.Session s = store.get(sid);
        if (s == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "no session"));
        }
        return ResponseEntity.ok(Map.of("sub", s.sub(), "permissions", s.permissions().size()));
    }

    @PostMapping("/session/logout")
    public ResponseEntity<Map<String, Object>> sessionLogout(@CookieValue(value = "sid", required = false) String sid) {
        ResponseCookie gone = ResponseCookie.from("sid", "").maxAge(Duration.ZERO).path("/").build();
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, gone.toString()).body(Map.of("revoked", store.revoke(sid)));
    }

    @PostMapping("/jwt/login")
    public Map<String, Object> jwtLogin(@RequestBody Map<String, Object> body) throws JOSEException {
        String token = auth.issue(String.valueOf(body.get("sub")), permissions(count(body)));
        return Map.of("access_token", token, "bytes", token.length());
    }

    @GetMapping("/jwt/me")
    public ResponseEntity<Map<String, Object>> jwtMe(@RequestHeader(value = "Authorization", defaultValue = "") String a) {
        try {
            JWTClaimsSet c = auth.verify(a.replaceFirst("^Bearer ", ""));
            return ResponseEntity.ok(Map.of("sub", c.getSubject(), "permissions", c.getStringListClaim("permissions").size(),
                    "banned_but_valid", banned.contains(c.getSubject())));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", e.getClass().getSimpleName()));
        }
    }

    @PostMapping("/jwt/logout")
    public Map<String, Object> jwtLogout() {
        return Map.of("revoked", false, "note", "the client must forget the token; copies work until exp");
    }

    @PostMapping("/admin/ban/{sub}")
    public Map<String, Object> ban(@PathVariable String sub) {
        banned.add(sub);
        return Map.of("sessions_revoked", store.revokeUser(sub), "jwts_revoked", 0);
    }
}
