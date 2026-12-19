/*
 * The orders API the SBOM describes: Spring Boot web, nothing else.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.supplychain.sbomapp;

import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@SpringBootApplication
@RestController
public class SbomAppApplication {

    public static void main(String[] args) {
        SpringApplication.run(SbomAppApplication.class, args);
    }

    @GetMapping("/orders/{id}")
    public Map<String, Object> order(@PathVariable long id) {
        return Map.of("id", id, "status", "shipped");
    }
}
