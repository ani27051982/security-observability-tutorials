/*
 * Orders service on dynamic Postgres credentials: OpenBao issues the user, a scheduler renews and rotates it.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
@EnableConfigurationProperties(DyndbProperties.class)
public class DyndbApplication {

    public static void main(String[] args) {
        SpringApplication.run(DyndbApplication.class, args);
    }
}
