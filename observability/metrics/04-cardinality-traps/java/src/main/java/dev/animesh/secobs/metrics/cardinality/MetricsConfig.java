/*
 * The fix as configuration: at most tenant.limit distinct values of the tenant tag on orders.lookups; meters
 * beyond that are denied (Micrometer logs it once). Spring's http.server.requests already uses the uri template.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.cardinality;

import io.micrometer.core.instrument.config.MeterFilter;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
class MetricsConfig {

    static MeterFilter tenantCap(int limit) {
        return MeterFilter.maximumAllowableTags("orders.lookups", "tenant", limit, MeterFilter.deny());
    }

    @Bean
    MeterFilter tenantCapFilter(@Value("${tenant.limit:20}") int limit) {
        return tenantCap(limit);
    }
}
