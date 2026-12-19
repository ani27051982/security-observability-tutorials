/*
 * Series counts with and without the MeterFilter; the uri tag is the route template, not the path.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.cardinality;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.micrometer.metrics.test.autoconfigure.AutoConfigureMetrics;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureMetrics
class CardinalityTest {

    @Autowired
    MockMvc mvc;

    static long meters(SimpleMeterRegistry registry, String name) {
        return registry.getMeters().stream().map(Meter::getId).filter(id -> id.getName().equals(name)).count();
    }

    @Test
    void perUserTagGrowsWithUsersAndTheCapHoldsTenants() {
        SimpleMeterRegistry naive = new SimpleMeterRegistry();
        SimpleMeterRegistry capped = new SimpleMeterRegistry();
        capped.config().meterFilter(MetricsConfig.tenantCap(20));
        for (int i = 0; i < 2_000; i++) {
            naive.counter("orders.lookups.by.user", "user", "u-" + i).increment();
            capped.counter("orders.lookups", "tenant", "t-" + (i % 50)).increment();
        }
        assertThat(meters(naive, "orders.lookups.by.user")).isEqualTo(2_000);
        assertThat(meters(capped, "orders.lookups")).isEqualTo(20);
    }

    @Test
    void httpServerRequestsUsesTheRouteTemplate() throws Exception {
        for (int i = 0; i < 50; i++) {
            mvc.perform(get("/users/u-" + i + "/orders/o-1").header("x-tenant", "t-" + i)).andExpect(status().isOk());
        }
        String text = mvc.perform(get("/actuator/prometheus")).andReturn().getResponse().getContentAsString();
        assertThat(text).contains("uri=\"/users/{userId}/orders/{orderId}\"").doesNotContain("uri=\"/users/u-1/");
        long tenantSeries = text.lines().filter(l -> l.startsWith("orders_lookups_total{")).count();
        assertThat(tenantSeries).isEqualTo(20);
    }

    @Test
    void mainStarts() {
        CardinalityApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
