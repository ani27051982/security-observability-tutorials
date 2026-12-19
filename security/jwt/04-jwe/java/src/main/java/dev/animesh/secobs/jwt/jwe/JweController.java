// HTTP: publish the encryption key, issue nested tokens, consume them naively or strictly.
// lab.trusted-issuer-jwk (a public ES256 JWK as JSON) makes the app trust an outside issuer.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.jwe;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class JweController {
    private final ECKey issuer;
    private final RSAKey recipient;
    private final ECKey trusted;

    public JweController(@Value("${lab.trusted-issuer-jwk:}") String trustedJwk) throws Exception {
        issuer = Nested.newIssuerKey("sig-1");
        recipient = Nested.newRecipientKey();
        trusted = trustedJwk.isBlank() ? issuer.toPublicJWK() : ECKey.parse(trustedJwk);
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        return Map.of("keys", List.of(recipient.toPublicJWK().toJSONObject()));
    }

    @PostMapping("/token")
    public Map<String, String> token(@RequestBody Map<String, String> body) throws Exception {
        long now = System.currentTimeMillis() / 1000;
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(Nested.ISSUER).audience(Nested.AUDIENCE).subject(body.get("sub"))
                .claim("email", body.getOrDefault("email", "alice@example.test")).issueTime(new Date(now * 1000))
                .expirationTime(new Date((now + 300) * 1000)).build();
        return Map.of("access_token", Nested.issueNested(issuer, recipient.toPublicJWK(), claims));
    }

    private static ResponseEntity<Map<String, Object>> view(Map<String, Object> claims) {
        Map<String, Object> out = new HashMap<>();
        out.put("sub", claims.get("sub"));
        out.put("role", claims.getOrDefault("role", "user"));
        out.put("email", claims.get("email"));
        return ResponseEntity.ok(out);
    }

    @GetMapping("/naive/me")
    public ResponseEntity<Map<String, Object>> naive(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        try {
            return view(Nested.naive(recipient, auth.replaceFirst("^Bearer ", "")));
        } catch (Nested.Rejected e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "rejected: " + e.getMessage()));
        }
    }

    @GetMapping("/strict/me")
    public ResponseEntity<Map<String, Object>> strict(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        try {
            return view(Nested.strict(recipient, trusted, auth.replaceFirst("^Bearer ", ""), () -> System.currentTimeMillis() / 1000)
                    .toJSONObject());
        } catch (Nested.Rejected e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "rejected: " + e.getMessage()));
        }
    }
}
