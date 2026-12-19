/*
 * Orders app reading its database secret from a mounted Kubernetes Secret, reloaded when it rotates.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.eso;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class EsoApplication {

    public static void main(String[] args) {
        SpringApplication.run(EsoApplication.class, args);
    }
}
