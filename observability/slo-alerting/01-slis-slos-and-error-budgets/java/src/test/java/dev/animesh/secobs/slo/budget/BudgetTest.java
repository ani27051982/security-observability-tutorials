/*
 * Unit tests: SLO validation, buckets, window sums, burn rates and the report on hand-made data.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.within;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class BudgetTest {

    static final Slo AVAIL = new Slo("a", "availability", 0.999, 30, null);
    static final Slo LATENCY = new Slo("l", "latency", 0.99, 30, 300.0);

    @Test
    void sloValidation() {
        assertThatThrownBy(() -> new Slo("x", "throughput", 0.99, 30, null)).hasMessageContaining("unknown SLO kind");
        assertThatThrownBy(() -> new Slo("x", "availability", 1.0, 30, null)).hasMessageContaining("no budget");
        assertThatThrownBy(() -> new Slo("x", "latency", 0.99, 30, null)).hasMessageContaining("thresholdMs");
        assertThat(AVAIL.budgetRatio()).isEqualTo(0.001);
    }

    @Test
    void requestsFoldIntoMinuteBucketsAndProbesAreNotValidEvents() {
        List<Bucket.Request> reqs = List.of(new Bucket.Request(0, 200, 10, "/orders/1"),
                new Bucket.Request(30, 503, 5, "/orders/2"), new Bucket.Request(59, 200, 900, "/orders/3"),
                new Bucket.Request(61, 404, 10, "/orders/4"), new Bucket.Request(62, 500, 1, "/healthz"),
                new Bucket.Request(63, 200, 1, "/metrics"));
        assertThat(Bucket.of(reqs, 300)).containsExactly(new Bucket(0, 3, 1, 1), new Bucket(1, 1, 0, 0));
        assertThat(LATENCY.bad(new Bucket(0, 3, 2, 7))).isEqualTo(7);
    }

    @Test
    void burnRateIsErrorRatioOverBudgetRatio() {
        assertThat(Budget.burnRate(144, 10_000, AVAIL)).isCloseTo(14.4, within(1e-9));
        assertThat(Budget.burnRate(0, 0, AVAIL)).isZero();
    }

    @Test
    void windowSumsClipAtTheEdges() {
        Budget b = new Budget(AVAIL, List.of(new Bucket(10, 100, 1, 0), new Bucket(12, 100, 3, 0)));
        assertThat(b.sums(12, 60)).containsExactly(200, 4);
        assertThat(b.sums(11, 1)).containsExactly(0, 0);
        assertThat(b.sums(500, 5)).containsExactly(0, 0);
        assertThat(b.sums(5, 5)).containsExactly(0, 0);
        assertThat(new Budget(AVAIL, List.of()).sums(0, 10)).containsExactly(0, 0);
    }

    @Test
    void reportOnAHandMadeDay() {
        List<Bucket> day = new ArrayList<>();
        for (int m = 0; m < 1440; m++) {
            day.add(new Bucket(m, 1000, m >= 1380 ? 2 : 0, 0));
        }
        Budget.Report r = new Budget(AVAIL, day).report(1439);
        assertThat(r.events()).isEqualTo(1_440_000);
        assertThat(r.bad()).isEqualTo(120);
        assertThat(r.burnRates().get("1h")).isCloseTo(2.0, within(1e-9));
        assertThat(r.hoursToExhaustion()).isCloseTo((1 - 120.0 / 1440) * 720 * 3, within(0.01));
        Budget.Report quiet = new Budget(AVAIL, List.of(new Bucket(0, 10, 0, 0))).report(0);
        assertThat(quiet.hoursToExhaustion()).isNull();
        assertThat(quiet.toMap(0.999)).containsEntry("hours_to_exhaustion", null);
        Budget.Report empty = new Budget(AVAIL, List.of()).report(0);
        assertThat(empty.sli()).isEqualTo(1.0);
        assertThat(empty.budgetConsumed()).isZero();
    }
}
