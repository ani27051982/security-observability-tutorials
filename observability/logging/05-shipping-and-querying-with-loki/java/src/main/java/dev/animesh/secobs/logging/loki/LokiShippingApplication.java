/*
 * checkout-java: ECS JSON lines in a log file that the OpenTelemetry Collector tails and pushes to Loki.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.loki;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class LokiShippingApplication {

    public static void main(String[] args) {
        SpringApplication.run(LokiShippingApplication.class, args);
    }
}
