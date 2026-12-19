/*
 * REST API: POST /v1/budget computes the report and the policy decision for posted request data.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BudgetController {

    private final BudgetPolicy policy;

    public BudgetController(BudgetPolicy policy) {
        this.policy = policy;
    }

    public record RequestIn(double ts, @Min(100) @Max(599) int status, @Min(0) double latencyMs, String path) { }

    public record Query(String slo, @NotNull @Size(max = 200_000) List<@Valid RequestIn> requests, Double at) { }

    @PostMapping("/v1/budget")
    public Map<String, Object> budget(@Valid @RequestBody Query q) {
        Slo slo = policy.slo(q.slo() == null ? "orders-availability" : q.slo());
        double threshold = policy.slos().stream().filter(s -> s.kind().equals("latency"))
                .findFirst().map(Slo::thresholdMs).orElse(300.0);
        List<Bucket> buckets = Bucket.of(q.requests().stream().map(r -> new Bucket.Request(r.ts(), r.status(),
                r.latencyMs(), r.path() == null ? "/orders" : r.path())).toList(), threshold);
        if (buckets.isEmpty()) {
            throw new NoValidRequests();
        }
        int at = q.at() == null ? buckets.get(buckets.size() - 1).minute() : (int) Math.floor(q.at() / 60);
        Budget.Report report = new Budget(slo, buckets).report(at);
        BudgetPolicy.Rule rule = policy.decide(report);
        Map<String, Object> out = report.toMap(slo.target());
        out.put("decision", rule.decision());
        out.put("action", rule.action());
        return out;
    }

    @GetMapping("/v1/policy")
    public BudgetPolicy policy() {
        return policy;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    static final class NoValidRequests extends RuntimeException { }

    @ExceptionHandler(IllegalArgumentException.class)
    @ResponseStatus(HttpStatus.NOT_FOUND)
    Map<String, String> unknown(IllegalArgumentException e) {
        return Map.of("error", e.getMessage());
    }

    @ExceptionHandler(NoValidRequests.class)
    @ResponseStatus(HttpStatus.UNPROCESSABLE_CONTENT)
    Map<String, String> empty() {
        return Map.of("error", "no valid requests");
    }
}
