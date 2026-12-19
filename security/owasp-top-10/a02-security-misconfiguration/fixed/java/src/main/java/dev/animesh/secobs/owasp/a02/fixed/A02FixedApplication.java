/*
 * OWASP A02:2025 Security Misconfiguration, fixed Spring Boot app: hardened settings, checked at startup.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a02.fixed;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A02FixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(A02FixedApplication.class, args);
    }
}
