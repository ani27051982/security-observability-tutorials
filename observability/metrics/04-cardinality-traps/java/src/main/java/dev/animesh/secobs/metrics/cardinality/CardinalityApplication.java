/*
 * Orders API whose per-tenant counter is capped by a MeterFilter so no tag can explode the series count.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.cardinality;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class CardinalityApplication {

    public static void main(String[] args) {
        SpringApplication.run(CardinalityApplication.class, args);
    }
}
