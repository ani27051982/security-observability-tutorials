/*
 * OWASP A04:2025 Cryptographic Failures, fixed Spring Boot app: bcrypt, AES-GCM, a key from configuration, SecureRandom.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a04.fixed;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A04FixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(A04FixedApplication.class, args);
    }
}
