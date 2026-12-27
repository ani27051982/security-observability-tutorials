// The fixed reports endpoints: generic errors with an incident id, a slot released on every path, one transaction.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.TypeMismatchException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class ReportsController {
    private static final Logger log = LoggerFactory.getLogger(ReportsController.class);
    /** Fake, test-only connection string: it shows what an exception message can carry. */
    static final String DSN = "jdbc:postgresql://db.internal:5432/reports?user=reports&password=dev-only-not-a-secret";
    public record Transfer(String source, String target, long amount) {}

    private final Pool pool;
    private final JdbcTemplate db;
    private final Bank bank;

    public ReportsController(Pool pool, JdbcTemplate db, Bank bank) {
        this.pool = pool;
        this.db = db;
        this.bank = bank;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/reports/{id}")
    public Map<String, Object> report(@PathVariable int id) {
        return Map.of("id", id, "title", "Quarterly report " + id, "revenue", 1_250_000);
    }

    @PostMapping("/imports")
    public Map<String, Object> importReport(@RequestBody Map<String, Object> body) {
        if (!body.containsKey("rows")) throw new IllegalStateException("import failed: could not reach " + DSN + " for " + body);
        return Map.of("imported", ((java.util.List<?>) body.get("rows")).size());
    }

    @GetMapping("/render/{id}")
    public Map<String, Object> render(@PathVariable String id) {
        pool.acquire();
        try {
            return Map.of("id", Integer.parseInt(id), "pages", 3);
        } catch (NumberFormatException e) {
            throw new ResponseStatusException(HttpStatus.valueOf(422), "report id must be a number");
        } finally {
            pool.release();                         // on every path, including the ones nobody tested
        }
    }

    @PostMapping("/transfer")
    public Map<String, String> transfer(@RequestBody Transfer t) {
        bank.transfer(t.source(), t.target(), t.amount());
        return Map.of("status", "done");
    }

    @GetMapping("/accounts")
    public Map<String, Object> accounts() {
        Map<String, Object> out = new LinkedHashMap<>();
        db.query("SELECT name, balance FROM accounts ORDER BY name", rs -> {
            out.put(rs.getString(1), rs.getLong(2));
        });
        return out;
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> status(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }

    /** An id that is not a number or a body that is not JSON is the client's mistake, not an incident. */
    @ExceptionHandler({TypeMismatchException.class, HttpMessageNotReadableException.class})
    ResponseEntity<Map<String, String>> malformed() {
        return ResponseEntity.badRequest().body(Map.of("detail", "malformed request"));
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, String>> generic(Exception e) {
        String incident = UUID.randomUUID().toString();
        log.error("incident {}", incident, e);                                // details stay in the server log
        return ResponseEntity.status(500).body(Map.of("error", "internal error", "incident_id", incident));
    }
}
