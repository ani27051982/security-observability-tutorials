/*
 * Spring Boot entry point; the spec comes from SLO_SPEC (default: the lesson's slo-spec.yaml).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.burnrate;

import java.io.IOException;
import java.nio.file.Path;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class BurnRateApplication {

    @Bean
    Spec spec(@Value("${slo.spec}") String file) throws IOException {
        return Spec.load(Path.of(file));
    }

    public static void main(String[] args) {
        SpringApplication.run(BurnRateApplication.class, args);
    }
}
