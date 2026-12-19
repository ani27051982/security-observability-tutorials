// Lesson 03 (Java): GET /me returns claims of the signed-in user (never a token), /healthz, /logged-out.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.oidclogin;

import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MeController {

    @GetMapping("/me")
    public Map<String, Object> me(@AuthenticationPrincipal OidcUser user) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sub", user.getSubject());
        out.put("username", user.getPreferredUsername());
        out.put("email", user.getEmail());
        out.put("name", user.getFullName());
        out.put("issuer", user.getIssuer().toString());
        return out;
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @GetMapping("/logged-out")
    public Map<String, String> loggedOut() {
        return Map.of("status", "logged out");
    }
}
