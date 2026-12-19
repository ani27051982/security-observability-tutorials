/*
 * OWASP A03:2025 Software Supply Chain Failures, vulnerable Spring Boot app: any index, any upload.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a03.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A03VulnApplication {
    public static void main(String[] args) {
        SpringApplication.run(A03VulnApplication.class, args);
    }
}
