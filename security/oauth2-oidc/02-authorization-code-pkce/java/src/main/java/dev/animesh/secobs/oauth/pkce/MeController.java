// Lesson 02 (Java): GET /me (who signed in, from the validated ID token) and GET /healthz.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.pkce;

import java.util.Map;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MeController {

    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal OidcUser user) {
        return Map.of("name", user.getName(), "sub", user.getSubject(), "issuer", user.getIssuer().toString());
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
