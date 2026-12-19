/*
 * Checkout and payments with the trace id and span id on every log line.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.traceids;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class TraceIdsApplication {

    public static void main(String[] args) {
        SpringApplication.run(TraceIdsApplication.class, args);
    }
}
