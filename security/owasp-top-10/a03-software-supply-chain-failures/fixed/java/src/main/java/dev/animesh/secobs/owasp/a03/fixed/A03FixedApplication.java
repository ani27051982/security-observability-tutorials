/*
 * OWASP A03:2025 Software Supply Chain Failures, fixed Spring Boot app: routed indexes, hash-pinned lock, signed plugins.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a03.fixed;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A03FixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(A03FixedApplication.class, args);
    }
}
