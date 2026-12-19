/*
 * OWASP A05:2025 Injection, vulnerable Spring Boot app: SQL, shell, SpEL and LDAP built by string concatenation.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a05.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A05VulnApplication {
    public static void main(String[] args) {
        SpringApplication.run(A05VulnApplication.class, args);
    }
}
