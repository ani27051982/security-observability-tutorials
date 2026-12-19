// Lesson 08 (Java): what the SPA can call: /me (claims, no tokens), /api/orders (proxied with the user's
// token over mTLS), /healthz.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import java.util.Map;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@RestController
public class BffController {
    private final RestClient orders;

    public BffController(RestClient orders) {
        this.orders = orders;
    }

    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal OidcUser user) {
        return Map.of("username", user.getPreferredUsername(), "sub", user.getSubject());
    }

    @GetMapping("/api/orders")
    public ResponseEntity<Map<String, Object>> orders() {
        try {
            return ResponseEntity.ok(orders.get().uri("/orders").retrieve().body(new ParameterizedTypeReference<>() { }));
        } catch (RestClientException e) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(Map.of("error", "orders service unreachable or refused"));
        }
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
