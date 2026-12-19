// Lesson 05 (Java): starts the reporting job that calls the orders API with a client credentials token.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.clientcredentials;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ReportingJobApplication {
    public static void main(String[] args) {
        SpringApplication.run(ReportingJobApplication.class, args);
    }
}
