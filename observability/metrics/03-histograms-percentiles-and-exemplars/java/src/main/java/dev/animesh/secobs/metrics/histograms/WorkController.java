/*
 * GET /work records one simulated latency into two timers: work.latency (SLO buckets, aggregatable across
 * instances) and work.latency.client (client-side p50/p99, computed inside this JVM, not aggregatable).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.histograms;

import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Random;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class WorkController {

    private final Timer histogram;
    private final Timer clientSide;
    private final double median;
    private final double sigma;
    private final Random random = new Random();

    WorkController(MeterRegistry registry, @Value("${profile.median:0.04}") double median,
            @Value("${profile.sigma:0.5}") double sigma) {
        this.median = median;
        this.sigma = sigma;
        this.histogram = timers(registry)[0];
        this.clientSide = timers(registry)[1];
    }

    static Timer[] timers(MeterRegistry registry) {
        Duration[] slos = Arrays.stream(PercentileMath.SLO_BUCKETS).mapToObj(s -> Duration.ofNanos((long) (s * 1e9)))
                .toArray(Duration[]::new);
        return new Timer[] {
            Timer.builder("work.latency").serviceLevelObjectives(slos).register(registry),
            Timer.builder("work.latency.client").publishPercentiles(0.5, 0.99).register(registry)};
    }

    @GetMapping("/work")
    Map<String, Double> work() {
        double seconds = Math.exp(Math.log(median) + sigma * random.nextGaussian());
        Duration d = Duration.ofNanos((long) (seconds * 1e9));
        histogram.record(d);
        clientSide.record(d);
        return Map.of("latency_seconds", seconds);
    }
}
