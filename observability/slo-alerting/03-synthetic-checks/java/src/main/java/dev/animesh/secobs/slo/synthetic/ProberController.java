/*
 * The prober's HTTP API: /probe?target= (blackbox exporter style), /metrics (the SLI), /results;
 * and the schedule that probes every check.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProberController {

    private final Prober prober;
    private final ProberMetrics metrics;

    public ProberController(Prober prober, ProberMetrics metrics) {
        this.prober = prober;
        this.metrics = metrics;
    }

    @Scheduled(fixedDelayString = "${probe.interval-ms:15000}")
    public void probeAll() {
        prober.config().checks().forEach(c -> metrics.record(prober.run(c)));
    }

    @GetMapping(value = "/probe", produces = MediaType.TEXT_PLAIN_VALUE)
    public String probe(@RequestParam String target) {
        return ProberMetrics.probeText(prober.run(prober.config().check(target)));
    }

    @GetMapping(value = "/metrics", produces = MediaType.TEXT_PLAIN_VALUE)
    public String metrics() {
        return metrics.text();
    }

    @GetMapping("/results")
    public Map<String, Prober.Result> results() {
        return metrics.results();
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @ExceptionHandler(IllegalArgumentException.class)
    @ResponseStatus(HttpStatus.NOT_FOUND)
    Map<String, String> unknown(IllegalArgumentException e) {
        return Map.of("error", e.getMessage());
    }
}
