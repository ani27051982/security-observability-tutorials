// Lesson 04 (Java): starts the orders API as an OAuth resource server.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.resourceserver;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ResourceServerApplication {
    public static void main(String[] args) {
        SpringApplication.run(ResourceServerApplication.class, args);
    }
}
