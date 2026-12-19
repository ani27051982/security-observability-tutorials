/*
 * Orders API whose every log line is one JSON document (Spring Boot structured logging).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.structured;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class StructuredLogsApplication {

    public static void main(String[] args) {
        SpringApplication.run(StructuredLogsApplication.class, args);
    }
}
