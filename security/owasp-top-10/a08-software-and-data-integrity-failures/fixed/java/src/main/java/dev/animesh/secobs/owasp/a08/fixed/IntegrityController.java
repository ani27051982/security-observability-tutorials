// The fixed endpoints: signed JSON preferences, and a payment webhook verified over its raw bytes.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.fixed;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class IntegrityController {
    static final long TOLERANCE_SECONDS = 300;
    static final long REMEMBER_SECONDS = 31 * 86_400;             // longer than the provider can resend (Stripe: 30 days, by hand)
    final Map<Integer, String> orders = new ConcurrentHashMap<>(Map.of(1, "unpaid", 2, "unpaid"));
    final Map<String, Long> seen = new LinkedHashMap<>();          // event id -> when it was applied, oldest first; guarded by itself
    private final JsonMapper json = JsonMapper.builder().build();
    private final SignedCookies cookies;
    private final byte[] secret;
    private final Clock clock;

    public IntegrityController(SignedCookies cookies, Clock clock, @Value("${a08.webhook-secret}") String secret) {
        if (secret.isBlank()) throw new IllegalStateException("a08.webhook-secret (A08_WEBHOOK_SECRET) must be set");
        this.cookies = cookies;
        this.clock = clock;
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
    }

    public static String signature(byte[] secret, long timestamp, byte[] body) {
        byte[] signed = (timestamp + ".").getBytes(StandardCharsets.UTF_8);
        byte[] all = new byte[signed.length + body.length];
        System.arraycopy(signed, 0, all, 0, signed.length);
        System.arraycopy(body, 0, all, signed.length, body.length);
        return "t=" + timestamp + ",v1=" + HexFormat.of().formatHex(SignedCookies.hmac(secret, all));
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/prefs")
    public ResponseEntity<Object> save(@RequestBody Object prefs) {
        if (!(prefs instanceof Map)) throw new ResponseStatusException(HttpStatusCode.valueOf(422), "preferences must be an object");
        String signed = cookies.sign(prefs);
        if (signed.length() > SignedCookies.MAX_COOKIE) {          // read() would refuse it on every later request
            throw new ResponseStatusException(HttpStatusCode.valueOf(422), "preferences are too large");
        }
        var cookie = ResponseCookie.from("prefs", signed).httpOnly(true).sameSite("Lax").build();
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie.toString()).body(prefs);
    }

    @GetMapping("/prefs")
    public Map<String, Object> read(@CookieValue(name = "prefs", required = false) String cookie) {
        if (cookie == null) return Map.of();
        try {
            return cookies.verify(cookie);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "preferences rejected: " + e.getMessage());
        }
    }

    private void verify(String header, byte[] body) {
        long timestamp;
        String given;
        try {
            Map<String, String> f = new java.util.HashMap<>();
            for (String part : header.split(",")) {
                String[] kv = part.split("=", 2);
                f.put(kv[0], kv[1]);
            }
            timestamp = Long.parseLong(f.get("t"));
            given = f.get("v1");
        } catch (RuntimeException e) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "missing or malformed signature");
        }
        if (Math.abs(clock.instant().getEpochSecond() - timestamp) > TOLERANCE_SECONDS) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "timestamp outside tolerance");
        }
        String expected = signature(secret, timestamp, body).split("v1=")[1];
        if (given == null || !MessageDigest.isEqual(given.getBytes(StandardCharsets.UTF_8), expected.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "bad signature");
        }
    }

    @PostMapping("/webhooks/payment")
    public Map<String, Object> webhook(@RequestBody byte[] body, @RequestHeader(name = "X-Signature", defaultValue = "") String sig) {
        verify(sig, body);                                         // the exact bytes that were signed
        Map<?, ?> event;
        try {
            event = json.readValue(body, Map.class);
        } catch (JacksonException e) {
            event = Map.of();
        }
        if (!(event.get("id") instanceof String id) || !(event.get("order_id") instanceof Integer orderId) || event.get("status") == null) {
            throw new ResponseStatusException(HttpStatusCode.valueOf(422), "event needs id, order_id and status");
        }
        long now = clock.instant().getEpochSecond();
        synchronized (seen) {                                      // look and remember in one step: deliveries can overlap
            var oldest = seen.values().iterator();
            while (oldest.hasNext() && oldest.next() < now - REMEMBER_SECONDS) oldest.remove();
            if (seen.containsKey(id)) return Map.of("received", id, "duplicate", true);
            if (!orders.containsKey(orderId)) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown order");
            seen.put(id, now);
            orders.put(orderId, event.get("status").toString());
        }
        return Map.of("received", id, "duplicate", false);
    }

    @GetMapping("/orders/{id}")
    public Map<String, Object> order(@PathVariable int id) {
        if (!orders.containsKey(id)) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown order");
        return Map.of("id", id, "status", orders.get(id));
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }
}
