/*
 * checkout-java: Micrometer meters exported two ways at once, Prometheus scrape and OTLP push.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.otel;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class OtelMetricsApplication {

    public static void main(String[] args) {
        SpringApplication.run(OtelMetricsApplication.class, args);
    }
}
