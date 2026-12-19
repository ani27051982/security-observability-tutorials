/*
 * OWASP A01:2025 Broken Access Control, fixed Spring Boot app: deny by default, check owner and role.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.fixed;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A01FixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(A01FixedApplication.class, args);
    }
}
