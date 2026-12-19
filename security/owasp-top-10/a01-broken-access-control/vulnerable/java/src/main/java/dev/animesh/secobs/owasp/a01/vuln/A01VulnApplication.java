/*
 * OWASP A01:2025 Broken Access Control, vulnerable Spring Boot app: signed in is treated as allowed.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A01VulnApplication {
    public static void main(String[] args) {
        SpringApplication.run(A01VulnApplication.class, args);
    }
}
