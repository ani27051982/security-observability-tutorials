/*
 * Entry point of the hand-instrumented shop (Java version of tracing_concepts.shop).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.concepts;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ShopApplication {
    public static void main(String[] args) {
        SpringApplication.run(ShopApplication.class, args);
    }
}
