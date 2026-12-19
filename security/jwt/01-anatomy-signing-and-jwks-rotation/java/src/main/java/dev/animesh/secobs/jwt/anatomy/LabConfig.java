// The key ring bean, configured by lab.* properties. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class LabConfig {
    @Bean
    KeyRing keyRing(@Value("${lab.alg:ES256}") String alg, @Value("${lab.issuer:https://issuer.lab.test}") String issuer,
                    @Value("${lab.jwks-cache-ttl:300}") long cacheTtl) {
        return new KeyRing(alg, () -> System.currentTimeMillis() / 1000, 300, 60, cacheTtl, true, issuer, "lab-api");
    }
}
