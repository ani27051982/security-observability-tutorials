/*
 * No server span for Prometheus scrapes and health probes: one a second would bury the real traces.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import io.micrometer.observation.ObservationPredicate;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.server.observation.ServerRequestObservationContext;

@Configuration
public class TracingConfig {

    @Bean
    ObservationPredicate skipScrapesAndProbes() {
        return (name, context) -> !(context instanceof ServerRequestObservationContext server
                && ObserveFilter.unobserved(server.getCarrier().getRequestURI()));
    }
}
