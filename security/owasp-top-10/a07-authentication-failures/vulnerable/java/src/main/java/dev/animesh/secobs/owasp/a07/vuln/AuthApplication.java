// Entry point of the vulnerable A07 login service and the clock it reads TOTP time from.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.vuln;

import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class AuthApplication {
    public static void main(String[] args) {
        SpringApplication.run(AuthApplication.class, args);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    Passwords passwords(@Value("${auth.pbkdf2-iterations}") int iterations) {
        return new Passwords(iterations);
    }
}
