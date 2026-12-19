// Entry point of the fixed A08 service. Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.fixed;

import java.time.Clock;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class IntegrityApplication {
    public static void main(String[] args) {
        SpringApplication.run(IntegrityApplication.class, args);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }
}
