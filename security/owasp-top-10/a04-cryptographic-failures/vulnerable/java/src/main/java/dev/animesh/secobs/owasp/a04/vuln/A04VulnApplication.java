/*
 * OWASP A04:2025 Cryptographic Failures, vulnerable Spring Boot app: MD5, AES-ECB, a key in the jar, java.util.Random.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a04.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class A04VulnApplication {
    public static void main(String[] args) {
        SpringApplication.run(A04VulnApplication.class, args);
    }
}
