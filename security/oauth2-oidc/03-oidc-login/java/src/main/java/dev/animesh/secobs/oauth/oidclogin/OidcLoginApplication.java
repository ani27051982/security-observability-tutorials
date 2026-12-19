// Lesson 03 (Java): starts the web app that signs users in with OpenID Connect.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.oidclogin;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class OidcLoginApplication {
    public static void main(String[] args) {
        SpringApplication.run(OidcLoginApplication.class, args);
    }
}
