// Entry point of the vulnerable A08 service. Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class IntegrityApplication {
    public static void main(String[] args) {
        SpringApplication.run(IntegrityApplication.class, args);
    }
}
