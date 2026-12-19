/*
 * OWASP A02:2025 Security Misconfiguration, vulnerable Spring Boot app: the code is fine, the settings are not.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a02.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A02VulnApplication {
    public static void main(String[] args) {
        SpringApplication.run(A02VulnApplication.class, args);
    }
}
