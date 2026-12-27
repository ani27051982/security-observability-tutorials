// Lesson 08 (Java): what the SPA can call: /me (claims, no tokens), /api/orders (proxied with the user's
// token over mTLS), /healthz. A refused refresh ends the session with 401; a provider that is down is a 503.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.ClientAuthorizationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@RestController
public class BffController {
    /** The refresh token is expired, revoked or used before; or the refused request before this one removed the tokens. */
    private static final Set<String> SESSION_OVER = Set.of(OAuth2ErrorCodes.INVALID_GRANT, "client_authorization_required");

    private final RestClient orders;

    public BffController(RestClient orders) {
        this.orders = orders;
    }

    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal OidcUser user) {
        return Map.of("username", user.getPreferredUsername(), "sub", user.getSubject());
    }

    @GetMapping("/api/orders")
    public ResponseEntity<Map<String, Object>> orders(HttpServletRequest request) {
        try {
            return ResponseEntity.ok(orders.get().uri("/orders").retrieve().body(new ParameterizedTypeReference<>() { }));
        } catch (ClientAuthorizationException e) {
            if (!SESSION_OVER.contains(e.getError().getErrorCode())) { // no usable answer: that says nothing about the user
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header(HttpHeaders.RETRY_AFTER, "5")
                        .body(Map.of("error", "identity provider unavailable, try again"));
            }
            endSession(request);
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "session expired, sign in again"));
        } catch (RestClientException e) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(Map.of("error", "orders service unreachable or refused"));
        }
    }

    private static void endSession(HttpServletRequest request) {
        SecurityContextHolder.clearContext();
        HttpSession session = request.getSession(false);
        if (session != null) {
            try {
                session.invalidate();
            } catch (IllegalStateException e) {
                // another request of this browser was refused too and has just ended it
            }
        }
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
