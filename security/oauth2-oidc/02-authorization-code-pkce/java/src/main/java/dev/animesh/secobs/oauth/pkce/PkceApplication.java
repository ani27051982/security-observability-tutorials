// Lesson 02 (Java): starts the client that signs users in with authorization code + PKCE.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.pkce;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class PkceApplication {
    public static void main(String[] args) {
        SpringApplication.run(PkceApplication.class, args);
    }
}
