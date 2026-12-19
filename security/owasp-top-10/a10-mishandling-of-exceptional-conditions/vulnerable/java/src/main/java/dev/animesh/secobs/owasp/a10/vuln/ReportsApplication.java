// Entry point of the vulnerable A10 reports service. Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ReportsApplication {
    public static void main(String[] args) {
        SpringApplication.run(ReportsApplication.class, args);
    }
}
