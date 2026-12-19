/*
 * Signup and payment API that logs carelessly, with every value redacted on its way out.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.redaction;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class RedactionApplication {

    public static void main(String[] args) {
        SpringApplication.run(RedactionApplication.class, args);
    }
}
