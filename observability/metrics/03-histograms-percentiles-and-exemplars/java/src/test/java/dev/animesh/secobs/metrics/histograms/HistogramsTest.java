/*
 * Client-side percentiles cannot be combined across instances; SLO buckets can. Measured on a seeded fleet.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.histograms;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.distribution.CountAtBucket;
import io.micrometer.core.instrument.distribution.HistogramSnapshot;
import io.micrometer.core.instrument.distribution.ValueAtPercentile;
import io.micrometer.prometheusmetrics.PrometheusConfig;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.micrometer.metrics.test.autoconfigure.AutoConfigureMetrics;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureMetrics
class HistogramsTest {

    @Autowired
    MockMvc mvc;

    static double[] lognormal(Random r, double median, double sigma, int n) {
        double[] out = new double[n];
        for (int i = 0; i < n; i++) {
            out[i] = Math.exp(Math.log(median) + sigma * r.nextGaussian());
        }
        return out;
    }

    @Test
    void averagingClientSidePercentilesIsWrongAndMergingBucketsIsNot() {
        Random r = new Random(7);
        List<double[]> fleet = List.of(lognormal(r, 0.04, 0.5, 3000), lognormal(r, 0.04, 0.5, 3000),
                lognormal(r, 0.04, 0.5, 3000), lognormal(r, 0.3, 0.6, 1000));
        List<Double> clientP99 = new ArrayList<>();
        long[] merged = new long[PercentileMath.SLO_BUCKETS.length + 1];
        List<Double> all = new ArrayList<>();
        for (double[] instance : fleet) {
            PrometheusMeterRegistry registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
            Timer[] timers = WorkController.timers(registry);
            for (double v : instance) {
                Duration d = Duration.ofNanos((long) (v * 1e9));
                timers[0].record(d);
                timers[1].record(d);
                all.add(v);
            }
            HistogramSnapshot client = timers[1].takeSnapshot();
            for (ValueAtPercentile p : client.percentileValues()) {
                if (p.percentile() == 0.99) {
                    clientP99.add(p.value(java.util.concurrent.TimeUnit.SECONDS));
                }
            }
            CountAtBucket[] buckets = timers[0].takeSnapshot().histogramCounts();
            for (int i = 0; i < PercentileMath.SLO_BUCKETS.length; i++) {
                merged[i] += (long) buckets[i].count(); // Micrometer's bucket counts are cumulative
            }
            merged[merged.length - 1] += timers[0].count();
            assertThat(registry.scrape()).contains("work_latency_client_seconds{quantile=\"0.99\"}")
                    .contains("work_latency_seconds_bucket{le=\"0.3\"}");
        }
        double truth = PercentileMath.exact(all.stream().mapToDouble(Double::doubleValue).toArray(), 0.99);
        double averaged = PercentileMath.averageOf(clientP99);
        double fromBuckets = PercentileMath.classic(PercentileMath.SLO_BUCKETS, merged, 0.99);
        assertThat((truth - averaged) / truth).isGreaterThan(0.3); // the degraded instance disappears
        assertThat(Math.abs(fromBuckets - truth) / truth).isLessThan(0.15);
    }

    @Test
    void mathMatchesThePythonVersion() {
        double[] bounds = {0.1, 0.2, 0.4};
        long[] counts = PercentileMath.cumulative(new double[] {0.05, 0.15, 0.15, 0.3, 9.0}, bounds);
        assertThat(counts).containsExactly(1, 3, 4, 5);
        assertThat(PercentileMath.classic(bounds, counts, 0.5)).isCloseTo(0.1 + 0.1 * 1.5 / 2, org.assertj.core.data.Offset.offset(1e-12));
        assertThat(PercentileMath.classic(bounds, counts, 0.99)).isEqualTo(0.4);
        assertThat(PercentileMath.classic(bounds, new long[] {0, 0, 0, 0}, 0.5)).isNaN();
        assertThat(PercentileMath.exact(new double[] {1, 2, 3, 4}, 0.5)).isEqualTo(2);
        assertThat(PercentileMath.averageOf(List.of())).isNaN();
    }

    @Test
    void endpointRecordsBothTimers() throws Exception {
        for (int i = 0; i < 5; i++) {
            mvc.perform(get("/work")).andExpect(status().isOk());
        }
        String text = mvc.perform(get("/actuator/prometheus")).andReturn().getResponse().getContentAsString();
        assertThat(text).contains("work_latency_seconds_count 5").contains("work_latency_client_seconds{quantile=\"0.5\"}");
    }

    @Test
    void mainStarts() {
        HistogramsApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
