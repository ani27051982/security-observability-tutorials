/*
 * No server span for Prometheus scrapes and health probes: one a second would bury the real traces.
 * And no personal data in the span's URL: the path is what the caller chose to send.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import io.micrometer.common.KeyValue;
import io.micrometer.observation.ObservationPredicate;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.server.observation.DefaultServerRequestObservationConvention;
import org.springframework.http.server.observation.ServerRequestObservationContext;
import org.springframework.http.server.observation.ServerRequestObservationConvention;

@Configuration
public class TracingConfig {

    @Bean
    ObservationPredicate skipScrapesAndProbes() {
        return (name, context) -> !(context instanceof ServerRequestObservationContext server
                && ObserveFilter.unobserved(server.getCarrier().getRequestURI()));
    }

    @Bean
    ServerRequestObservationConvention redactedUrl() {
        return new DefaultServerRequestObservationConvention() {
            @Override
            protected KeyValue httpUrl(ServerRequestObservationContext context) {
                KeyValue url = super.httpUrl(context);
                return KeyValue.of(url.getKey(), Redactor.text(url.getValue()));
            }
        };
    }
}
