/*
 * OWASP A05:2025 Injection, fixed Spring Boot app: parameters, argv, data-only templates, escaped filters and binds.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a05.fixed;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A05FixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(A05FixedApplication.class, args);
    }
}
