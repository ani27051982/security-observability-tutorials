// Entry point of the rate limiting lesson app; the clock is a bean so tests can move time.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ratelimit;

import java.util.function.DoubleSupplier;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class RateLimitApplication {
    public static void main(String[] args) {
        SpringApplication.run(RateLimitApplication.class, args);
    }

    @Bean
    DoubleSupplier labClock() {
        return () -> System.nanoTime() / 1e9;
    }
}
