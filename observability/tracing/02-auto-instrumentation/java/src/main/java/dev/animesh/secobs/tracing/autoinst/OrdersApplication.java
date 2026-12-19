/*
 * Entry point of the orders service. There is no tracing code anywhere in this module: run it with
 * -javaagent:opentelemetry-javaagent.jar and the agent adds the spans.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.autoinst;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class OrdersApplication {
    public static void main(String[] args) {
        SpringApplication.run(OrdersApplication.class, args);
    }
}
