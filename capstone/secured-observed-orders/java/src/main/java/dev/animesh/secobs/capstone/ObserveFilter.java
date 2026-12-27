/*
 * Runs inside the HTTP server span and outside Spring Security: refuses locked-out clients early,
 * then records RED metrics (exemplars come from the current span) and one access log line.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 2)   // after ServerHttpObservationFilter (+1), before Spring Security (-100)
public class ObserveFilter extends OncePerRequestFilter {

    static final Logger LOG = LoggerFactory.getLogger("orders");
    static final Pattern ORDER = Pattern.compile("^/orders/[^/]+$");
    static final Duration[] BUCKETS = {Duration.ofMillis(25), Duration.ofMillis(50), Duration.ofMillis(100),
        Duration.ofMillis(250), Duration.ofMillis(500), Duration.ofSeconds(1), Duration.ofMillis(2500)};

    private final MeterRegistry registry;
    private final AbuseGuard guard;
    private final SecurityEvents events;
    private final SecurityConfig.ErrorWriter errors;
    private final Tracer tracer;

    public ObserveFilter(MeterRegistry registry, AbuseGuard guard, SecurityEvents events,
                         SecurityConfig.ErrorWriter errors, org.springframework.beans.factory.ObjectProvider<Tracer> tracer) {
        this.tracer = tracer.getIfAvailable(() -> Tracer.NOOP);
        this.registry = registry;
        this.guard = guard;
        this.events = events;
        this.errors = errors;
    }

    /** Scrapes and probes: no RED sample, no log line (and no span, see TracingConfig). */
    static boolean unobserved(String path) {
        return path.equals("/metrics") || path.equals("/healthz");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return unobserved(request.getRequestURI());
    }

    static String route(String path) {
        if (path.equals("/orders")) {
            return "/orders";
        } else if (ORDER.matcher(path).matches()) {
            return "/orders/{id}";
        } else if (path.equals("/admin/faults")) {
            return "/admin/faults";
        }
        return "other";
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        long start = System.nanoTime();
        String route = route(req.getRequestURI());
        try {
            if (guard.locked("ip:" + req.getRemoteAddr())) {
                events.record("abuse.rate_limited", "key_type", "ip", "client", req.getRemoteAddr());
                res.setHeader("Retry-After", String.valueOf(guard.lockSeconds()));
                errors.write(res, 429, "too many failed attempts");
            } else {
                chain.doFilter(req, res);
            }
        } catch (AuthenticationServiceException e) {   // the issuer's keys: our failure, not the client's
            LOG.atError().log("token keys unavailable");
            errors.write(res, 503, "service unavailable");
        } finally {
            long nanos = System.nanoTime() - start;
            String status = String.valueOf(res.getStatus());
            Span span = tracer.currentSpan();
            if (res.getStatus() >= 500 && span != null) {   // a handled 5xx is still a failed request
                span.error(new IllegalStateException("HTTP " + status));
            }
            registry.counter("orders.http.requests", "method", req.getMethod(), "route", route, "status", status)
                    .increment();
            Timer.builder("orders.http.request.duration").tags("method", req.getMethod(), "route", route)
                    .serviceLevelObjectives(BUCKETS).register(registry).record(Duration.ofNanos(nanos));
            LOG.atInfo().addKeyValue("method", req.getMethod()).addKeyValue("route", route)
                    .addKeyValue("status", res.getStatus()).addKeyValue("duration_ms", Math.round(nanos / 1e5) / 10.0)
                    .log("request");
        }
    }
}
