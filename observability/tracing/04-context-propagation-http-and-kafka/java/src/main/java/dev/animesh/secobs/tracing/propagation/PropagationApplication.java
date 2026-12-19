/*
 * Entry point: orders (the edge) and payments in one process, plus a Kafka consumer (Java twin of services.py).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.propagation;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class PropagationApplication {
    public static void main(String[] args) {
        SpringApplication.run(PropagationApplication.class, args);
    }
}
