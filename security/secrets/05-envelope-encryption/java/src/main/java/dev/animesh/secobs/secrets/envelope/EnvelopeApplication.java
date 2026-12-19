/*
 * Orders records under envelope encryption: a Tink DEK per record, wrapped by a rotating KEK keyset.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.envelope;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class EnvelopeApplication {

    public static void main(String[] args) {
        SpringApplication.run(EnvelopeApplication.class, args);
    }
}
