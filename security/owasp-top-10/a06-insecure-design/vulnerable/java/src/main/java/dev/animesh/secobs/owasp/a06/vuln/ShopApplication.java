// Entry point of the vulnerable A06 shop. Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ShopApplication {
    public static void main(String[] args) {
        SpringApplication.run(ShopApplication.class, args);
    }
}
