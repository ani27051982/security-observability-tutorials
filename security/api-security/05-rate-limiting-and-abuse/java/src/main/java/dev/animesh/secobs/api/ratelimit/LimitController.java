// HTTP: login and orders, unlimited under /vulnerable (and keyed on spoofable XFF), limited under
// /fixed: per IP and per username on login, per user on the API; 429 + Retry-After + RateLimit.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ratelimit;

import jakarta.servlet.http.HttpServletRequest;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.DoubleSupplier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class LimitController {
    static final Map<String, String> USERS = Map.of("alice", "dev-only-not-a-secret", "bob", "dev-only-not-a-secret-either");
    static final Map<String, String> TOKENS = Map.of("lab-token-alice", "alice", "lab-token-bob", "bob");

    private final List<String> trustedProxies;
    private final TokenBucket naiveIp;
    private final TokenBucket ip;
    private final TokenBucket user;
    private final TokenBucket orders;
    final AtomicInteger vulnerableAttempts = new AtomicInteger();
    final AtomicInteger fixedAttempts = new AtomicInteger();

    public LimitController(DoubleSupplier labClock, @Value("${lab.trusted-proxies:127.0.0.1/32}") String proxies) {
        trustedProxies = List.of(proxies.split(","));
        naiveIp = new TokenBucket(5, 1.0 / 12, labClock);
        ip = new TokenBucket(5, 1.0 / 12, labClock);
        user = new TokenBucket(5, 1.0 / 180, labClock);
        orders = new TokenBucket(10, 5, labClock);
    }

    static ResponseEntity<Map<String, Object>> tooMany(TokenBucket.Decision d, String policy) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).header("Retry-After", String.valueOf(d.retryAfter()))
                .header("RateLimit-Policy", policy).header("RateLimit", "limit=" + d.limit() + ", remaining=0, reset=" + d.retryAfter())
                .body(Map.of("detail", "too many requests"));
    }

    static boolean passwordOk(Map<String, String> body) {
        String expected = USERS.get(String.valueOf(body.get("username")));
        boolean same = MessageDigest.isEqual(String.valueOf(expected).getBytes(StandardCharsets.UTF_8),
                String.valueOf(body.get("password")).getBytes(StandardCharsets.UTF_8));
        return same && expected != null;
    }

    static ResponseEntity<Map<String, Object>> loginResult(Map<String, String> body) {
        return passwordOk(body) ? ResponseEntity.ok(Map.of("token", "lab-token-" + body.get("username")))
                : ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "bad credentials"));
    }

    @GetMapping("/healthz")
    public Map<String, Object> healthz() {
        return Map.of("status", "ok", "vulnerable_login_attempts", vulnerableAttempts.get(), "fixed_login_attempts", fixedAttempts.get());
    }

    @PostMapping("/vulnerable/login")
    public ResponseEntity<Map<String, Object>> vLogin(@RequestBody Map<String, String> body, HttpServletRequest req) {
        TokenBucket.Decision d = naiveIp.take("ip:" + ClientIp.leftmostXff(req.getRemoteAddr(), req.getHeader("X-Forwarded-For")));
        if (!d.allowed()) {
            return tooMany(d, "5;w=60");
        }
        vulnerableAttempts.incrementAndGet();
        return loginResult(body);
    }

    @PostMapping("/fixed/login")
    public ResponseEntity<Map<String, Object>> fLogin(@RequestBody Map<String, String> body, HttpServletRequest req) {
        String xff = String.join(",", Collections.list(req.getHeaders("X-Forwarded-For")));   // several header lines are one list
        String client = ClientIp.trustedClientIp(req.getRemoteAddr(), xff, trustedProxies, 1);
        TokenBucket.Decision d = ip.take("ip:" + ClientIp.limitKey(client));
        if (!d.allowed()) {
            return tooMany(d, "5;w=60");
        }
        d = user.take("user:" + String.valueOf(body.get("username")).toLowerCase(java.util.Locale.ROOT));
        if (!d.allowed()) {
            return tooMany(d, "5;w=900");
        }
        fixedAttempts.incrementAndGet();
        return loginResult(body);
    }

    @GetMapping("/vulnerable/orders")
    public ResponseEntity<Map<String, Object>> vOrders(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        String u = TOKENS.get(auth.replaceFirst("^Bearer ", ""));
        return u == null ? ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "unauthenticated"))
                : ResponseEntity.ok(Map.of("user", u, "orders", List.of()));
    }

    @GetMapping("/fixed/orders")
    public ResponseEntity<Map<String, Object>> fOrders(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        String u = TOKENS.get(auth.replaceFirst("^Bearer ", ""));
        if (u == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "unauthenticated"));
        }
        TokenBucket.Decision d = orders.take("user:" + u);
        if (!d.allowed()) {
            return tooMany(d, "10;w=2");
        }
        return ResponseEntity.ok().header("RateLimit", "limit=" + d.limit() + ", remaining=" + d.remaining() + ", reset=0")
                .body(Map.of("user", u, "orders", List.of()));
    }
}
