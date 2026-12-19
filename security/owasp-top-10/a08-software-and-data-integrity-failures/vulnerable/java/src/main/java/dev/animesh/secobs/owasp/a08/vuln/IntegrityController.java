// The vulnerable endpoints: a Java-serialized cookie read with ObjectInputStream, and a webhook nobody verifies.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.vuln;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class IntegrityController {
    final Map<Integer, String> orders = new ConcurrentHashMap<>(Map.of(1, "unpaid", 2, "unpaid"));

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/prefs")
    public ResponseEntity<Map<String, String>> save(@RequestBody Map<String, String> prefs) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var out = new ObjectOutputStream(bytes)) {
            out.writeObject(new Preferences(prefs));
        }
        String cookie = Base64.getEncoder().encodeToString(bytes.toByteArray());
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, ResponseCookie.from("prefs", cookie).build().toString()).body(prefs);
    }

    @GetMapping("/prefs")
    public Map<String, String> read(@CookieValue(name = "prefs", required = false) String cookie) throws Exception {
        if (cookie == null) return Map.of();
        try (var in = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(cookie)))) {
            Object o = in.readObject();          // every readObject in the stream has run by now
            return ((Preferences) o).values();   // the cast fails too late to matter
        }
    }

    @PostMapping("/webhooks/payment")
    public Map<String, Object> webhook(@RequestBody Map<String, Object> event) {
        Integer id = (Integer) event.get("order_id");
        if (id == null || !orders.containsKey(id)) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown order");
        orders.put(id, String.valueOf(event.get("status")));   // the JSON says paid, so it is paid
        return Map.of("received", String.valueOf(event.get("id")));
    }

    @GetMapping("/orders/{id}")
    public Map<String, Object> order(@PathVariable int id) {
        if (!orders.containsKey(id)) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "unknown order");
        return Map.of("id", id, "status", orders.get(id));
    }
}
