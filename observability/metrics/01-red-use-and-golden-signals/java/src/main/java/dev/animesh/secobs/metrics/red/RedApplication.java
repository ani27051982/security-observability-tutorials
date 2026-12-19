/*
 * Orders API with RED metrics from Spring Boot's http.server.requests and USE gauges for a connection pool.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.red;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class RedApplication {

    public static void main(String[] args) {
        SpringApplication.run(RedApplication.class, args);
    }
}
