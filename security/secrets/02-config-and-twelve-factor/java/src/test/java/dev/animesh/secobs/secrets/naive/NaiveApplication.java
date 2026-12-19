/*
 * A test-only app that validates a secret with @Size, to show what Boot's failure report prints.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.naive;

import jakarta.validation.constraints.Size;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@SpringBootConfiguration
@EnableAutoConfiguration
@EnableConfigurationProperties(NaiveApplication.NaiveSettings.class)
public class NaiveApplication {

    @Validated
    @ConfigurationProperties("naive")
    record NaiveSettings(@Size(min = 16) String paymentsApiKey) {
    }
}
