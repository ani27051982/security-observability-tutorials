/*
 * The orders API: create (validated, unknown fields rejected), read your own (someone else's order
 * is a 404 like a missing one, and a security event), list by status, and the guarded fault switch.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrdersController {

    /** A refusal: the status and the message the client sees. */
    public static class Refused extends RuntimeException {
        final int status;
        final Long retryAfterS;

        public Refused(int status, String message) {
            this(status, message, null);
        }

        public Refused(int status, String message, Long retryAfterS) {
            super(message);
            this.status = status;
            this.retryAfterS = retryAfterS;
        }
    }

    public enum Status { open, shipped, cancelled }

    public record OrderIn(@NotNull @Pattern(regexp = "^[A-Z0-9][A-Z0-9-]{2,31}$") String sku,
                          @NotNull @Min(1) @Max(100) Integer quantity,
                          @Size(max = 200) @Pattern(regexp = "^[^\\p{Cntrl}]*$", message = "control characters are not allowed") String note,
                          @Size(max = 254) @Pattern(regexp = "^[^@\\s]+@[^@\\s]+\\.[A-Za-z]{2,}$") String shipToEmail) { }

    public record FaultsIn(@DecimalMin("0.0") @DecimalMax("1.0") double errorRate,
                           @Min(0) @Max(10_000) int latencyMs) { }

    private final OrderStore store;
    private final SecurityEvents events;
    private final AbuseGuard guard;
    private final Faults faults;
    private final OrdersProperties props;

    public OrdersController(OrderStore store, SecurityEvents events, AbuseGuard guard, Faults faults,
                            OrdersProperties props) {
        this.store = store;
        this.events = events;
        this.guard = guard;
        this.faults = faults;
        this.props = props;
    }

    private void notLocked(Jwt jwt) {
        if (guard.locked("sub:" + jwt.getSubject())) {
            events.record("abuse.rate_limited", "key_type", "subject", "subject", jwt.getSubject());
            throw new Refused(429, "too many failed attempts", guard.lockSeconds());
        }
    }

    @PostMapping("/orders")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> create(@Valid @RequestBody OrderIn order, @AuthenticationPrincipal Jwt jwt) {
        notLocked(jwt);
        Map<String, Object> saved = store.create(jwt.getSubject(), order.sku(), order.quantity(), order.note(),
                order.shipToEmail());
        List<String> found = InjectionSignatures.of(order.note());
        if (!found.isEmpty()) {
            events.record("input.suspicious_content", "order_id", saved.get("id"), "field", "note",
                    "signatures", String.join(",", found), "subject", jwt.getSubject());
        }
        ObserveFilter.LOG.atInfo().addKeyValue("order_id", saved.get("id")).addKeyValue("sku", saved.get("sku"))
                .addKeyValue("ship_to_email", saved.get("ship_to_email")).addKeyValue("subject", jwt.getSubject())
                .log("order created");
        return saved;
    }

    @GetMapping("/orders/{id}")
    public Map<String, Object> read(@PathVariable @Min(1) @Max(Integer.MAX_VALUE) long id, @AuthenticationPrincipal Jwt jwt) {
        notLocked(jwt);
        Map<String, Object> order = store.get(id).orElseThrow(() -> new Refused(404, "not found"));
        boolean admin = SecurityConfig.authorities(jwt).stream().anyMatch(a -> a.getAuthority().equals("ROLE_orders-admin"));
        if (!order.get("owner").equals(jwt.getSubject()) && !admin) {
            events.record("authz.idor_attempt", "order_id", id, "subject", jwt.getSubject());
            if (guard.fail("sub:" + jwt.getSubject())) {
                events.record("abuse.locked", "key_type", "subject", "subject", jwt.getSubject());
            }
            throw new Refused(404, "not found");     // the same answer as a missing order: no existence oracle
        }
        return order;
    }

    @GetMapping("/orders")
    public Map<String, Object> mine(@RequestParam(defaultValue = "open") Status status, @AuthenticationPrincipal Jwt jwt) {
        notLocked(jwt);
        return Map.of("orders", store.byOwner(jwt.getSubject(), status.name()));
    }

    @PostMapping("/admin/faults")
    public Map<String, Object> setFaults(@Valid @RequestBody FaultsIn f, @AuthenticationPrincipal Jwt jwt) {
        if (!props.faultsEnabled()) {
            throw new Refused(404, "not found");
        }
        boolean chaos = SecurityConfig.authorities(jwt).stream().anyMatch(a -> a.getAuthority().equals("ROLE_chaos-engineer"));
        if (!chaos) {
            events.record("authz.missing_role", "required", "chaos-engineer", "subject", jwt.getSubject());
            throw new Refused(403, "forbidden");
        }
        Map<String, Object> state = faults.set(f.errorRate(), f.latencyMs());
        SecurityEvents.SECURITY.atWarn().addKeyValue("event", "faults.changed").addKeyValue("subject", jwt.getSubject())
                .addKeyValue("error_rate", f.errorRate()).addKeyValue("latency_ms", f.latencyMs()).log("faults changed");
        return state;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }
}
