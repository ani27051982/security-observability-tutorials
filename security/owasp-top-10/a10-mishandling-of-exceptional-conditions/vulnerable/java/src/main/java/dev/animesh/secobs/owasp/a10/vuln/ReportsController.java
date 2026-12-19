// The vulnerable reports endpoints: leaky error bodies, a slot leaked on the error path, a half-committed transfer.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.vuln;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.ResponseEntity;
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
    /** Fake, test-only connection string: it shows what an exception message can carry. */
    static final String DSN = "jdbc:postgresql://db.internal:5432/reports?user=reports&password=dev-only-not-a-secret";
    public record Transfer(String source, String target, long amount) {}

    private final Pool pool;
    private final JdbcTemplate db;

    public ReportsController(Pool pool, JdbcTemplate db) {
        this.pool = pool;
        this.db = db;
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
        int pages = Integer.parseInt(id);           // NumberFormatException for "abc": the slot is never released
        pool.release();
        return Map.of("id", pages, "pages", 3);
    }

    @PostMapping("/transfer")
    public Map<String, String> transfer(@RequestBody Transfer t) {           // no transaction: each UPDATE commits
        db.update("UPDATE accounts SET balance = balance - ? WHERE name = ?", t.amount(), t.source());
        if (db.update("UPDATE accounts SET balance = balance + ? WHERE name = ?", t.amount(), t.target()) != 1) {
            throw new IllegalStateException("unknown account " + t.target());
        }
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

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, String>> debug(Exception e) {
        StringWriter trace = new StringWriter();
        e.printStackTrace(new PrintWriter(trace));
        return ResponseEntity.status(500).body(Map.of("error", String.valueOf(e.getMessage()), "type", e.getClass().getName(),
                "trace", trace.toString()));                                   // everything, to anyone
    }
}
