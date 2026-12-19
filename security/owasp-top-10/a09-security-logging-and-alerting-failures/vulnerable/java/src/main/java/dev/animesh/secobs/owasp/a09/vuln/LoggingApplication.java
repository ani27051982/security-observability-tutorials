// Entry point of the vulnerable A09 service. Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class LoggingApplication {
    public static void main(String[] args) {
        SpringApplication.run(LoggingApplication.class, args);
    }
}
