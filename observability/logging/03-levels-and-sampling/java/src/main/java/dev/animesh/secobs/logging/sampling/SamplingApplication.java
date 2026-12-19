/*
 * Runtime log levels with expiry, rate-limited noisy events and trace-id sampling.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.sampling;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class SamplingApplication {

    public static void main(String[] args) {
        SpringApplication.run(SamplingApplication.class, args);
    }
}
