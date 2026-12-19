// Entry point of the fixed A10 reports service. Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ReportsApplication {
    public static void main(String[] args) {
        SpringApplication.run(ReportsApplication.class, args);
    }
}
