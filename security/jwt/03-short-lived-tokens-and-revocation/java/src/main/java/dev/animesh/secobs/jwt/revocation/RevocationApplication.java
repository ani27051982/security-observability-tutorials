// Entry point of the short-lived tokens and revocation app. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class RevocationApplication {
    public static void main(String[] args) {
        SpringApplication.run(RevocationApplication.class, args);
    }
}
