/*
 * Orders in H2 through JdbcTemplate, with placeholders only: injection in a value stays data.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.stereotype.Repository;

@Repository
public class OrderStore {

    static final String COLUMNS = "id, owner, sku, quantity, note, ship_to_email, status";
    private final JdbcTemplate jdbc;
    private final ObservationRegistry observations;

    public OrderStore(JdbcTemplate jdbc, ObservationRegistry observations) {
        this.jdbc = jdbc;
        this.observations = observations;
        jdbc.execute("CREATE TABLE IF NOT EXISTS orders (id BIGINT AUTO_INCREMENT PRIMARY KEY, owner VARCHAR(64) NOT NULL,"
                + " sku VARCHAR(32) NOT NULL, quantity INT NOT NULL, note VARCHAR(200), ship_to_email VARCHAR(254),"
                + " status VARCHAR(16) NOT NULL DEFAULT 'open')");
    }

    private <T> T db(String name, String operation, java.util.function.Supplier<T> work) {
        Observation observation = Observation.createNotStarted(name, observations).lowCardinalityKeyValue("db.system", "h2")
                .lowCardinalityKeyValue("db.operation", operation).start();
        Observation.Scope scope = observation.openScope();
        try {
            return work.get();
        } catch (RuntimeException e) {
            observation.getContext().setError(e);   // the "error" tag of the db metrics: only the type
            record(e);
            throw e;
        } finally {
            scope.close();
            observation.stop();
        }
    }

    /**
     * Marks the span and records the exception, redacted. observe() would record it as it is, and H2 writes the value
     * it refused into the message: "Value too long for column ...: 'bob@example.com...'".
     */
    private static void record(RuntimeException e) {
        StringWriter stack = new StringWriter();
        e.printStackTrace(new PrintWriter(stack));
        Span span = Span.current();
        span.recordException(e, Attributes.of(
                AttributeKey.stringKey("exception.message"), Redactor.text(String.valueOf(e.getMessage())),
                AttributeKey.stringKey("exception.stacktrace"), Redactor.text(stack.toString())));
        span.setStatus(StatusCode.ERROR, e.getClass().getSimpleName());
    }

    public Map<String, Object> create(String owner, String sku, int quantity, String note, String email) {
        return db("db.insert", "INSERT", () -> {
            GeneratedKeyHolder keys = new GeneratedKeyHolder();
            jdbc.update(con -> {
                PreparedStatement ps = con.prepareStatement(
                        "INSERT INTO orders (owner, sku, quantity, note, ship_to_email) VALUES (?, ?, ?, ?, ?)",
                        Statement.RETURN_GENERATED_KEYS);
                ps.setString(1, owner);
                ps.setString(2, sku);
                ps.setInt(3, quantity);
                ps.setString(4, note);
                ps.setString(5, email);
                return ps;
            }, keys);
            return get(keys.getKey().longValue()).orElseThrow();
        });
    }

    public Optional<Map<String, Object>> get(long id) {
        return db("db.select", "SELECT", () -> jdbc.queryForList(
                "SELECT " + COLUMNS + " FROM orders WHERE id = ?", id).stream().findFirst().map(OrderStore::lower));
    }

    public List<Map<String, Object>> byOwner(String owner, String status) {
        return db("db.select", "SELECT", () -> jdbc.queryForList(
                "SELECT " + COLUMNS + " FROM orders WHERE owner = ? AND status = ? ORDER BY id", owner, status)
                .stream().map(OrderStore::lower).toList());
    }

    static Map<String, Object> lower(Map<String, Object> row) {
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        row.forEach((k, v) -> out.put(k.toLowerCase(), v));
        return out;
    }
}
