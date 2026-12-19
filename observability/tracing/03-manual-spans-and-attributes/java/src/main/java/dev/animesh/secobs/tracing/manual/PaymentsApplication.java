/*
 * Entry point of the hand-traced payments service (Java version of tracing_manual.payments).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.manual;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class PaymentsApplication {
    public static void main(String[] args) {
        SpringApplication.run(PaymentsApplication.class, args);
    }
}
