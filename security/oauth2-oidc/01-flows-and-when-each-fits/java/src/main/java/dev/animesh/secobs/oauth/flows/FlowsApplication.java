// Lesson 01 (Java): starts the flow advisor (GET /flows, POST /advise).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.flows;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class FlowsApplication {
    public static void main(String[] args) {
        SpringApplication.run(FlowsApplication.class, args);
    }
}
