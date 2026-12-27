// HTTP: publish the JWKS, issue tokens, verify bearer tokens, and (lab only) rotate and purge keys.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class JwksController {
    private final KeyRing ring;
    private final JwksVerifier verifier;
    private final boolean admin;

    public JwksController(KeyRing ring, @Value("${lab.jwks-url:}") String jwksUrl,
                          @Value("${lab.trusted-issuer:}") String trustedIssuer, @Value("${lab.admin:false}") boolean admin,
                          @Value("${lab.verifier-cache-ttl:-1}") long verifierCacheTtl) {
        this.ring = ring;
        this.admin = admin;
        Supplier<JWKSet> fetch = jwksUrl.isBlank() ? ring::jwks : httpFetch(jwksUrl);
        long ttl = verifierCacheTtl < 0 ? ring.jwksCacheTtl() : verifierCacheTtl;
        this.verifier = new JwksVerifier(fetch, trustedIssuer.isBlank() ? ring.issuer() : trustedIssuer, ring.audience(),
                () -> System.currentTimeMillis() / 1000, ttl, ttl == 0 ? 0 : 30, 30);
    }

    static Supplier<JWKSet> httpFetch(String url) {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        return () -> {
            try {
                HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5)).build(),
                        HttpResponse.BodyHandlers.ofString());
                return JWKSet.parse(r.body());
            } catch (Exception e) {
                throw new IllegalStateException("cannot fetch JWKS from " + url, e);
            }
        };
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }

    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        return ResponseEntity.ok().cacheControl(CacheControl.maxAge(Duration.ofSeconds(ring.jwksCacheTtl())).cachePublic())
                .body(ring.jwks().toJSONObject(true));
    }

    @PostMapping("/token")
    public Map<String, Object> token(@RequestBody Map<String, String> body) throws JOSEException {
        return Map.of("access_token", ring.sign(body.get("sub")), "token_type", "Bearer", "expires_in", ring.tokenTtl(),
                "kid", ring.active().kid());
    }

    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> me(@RequestHeader(value = "Authorization", defaultValue = "") String auth) {
        if (!auth.startsWith("Bearer ")) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "missing bearer token"));
        }
        String token = auth.substring(7);
        try {
            JWTClaimsSet claims = verifier.verify(token);
            return ResponseEntity.ok(Map.of("sub", claims.getSubject(), "iss", claims.getIssuer(), "kid",
                    SignedJWT.parse(token).getHeader().getKeyID()));
        } catch (JwksVerifier.InvalidTokenException | ParseException e) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "invalid token: " + e.getMessage()));
        } catch (JwksVerifier.KeysUnavailableException e) { // a 401 would log every user out because the issuer is down
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header("Retry-After", "30")
                    .body(Map.of("detail", e.getMessage()));
        }
    }

    @PostMapping("/admin/rotate")
    public ResponseEntity<Object> rotate() {
        if (!admin) {
            return ResponseEntity.notFound().build();
        }
        try {
            ring.rotate();
            return ResponseEntity.ok(ring.states());
        } catch (KeyRing.RotationTooEarlyException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("detail", e.getMessage()));
        }
    }

    @PostMapping("/admin/purge")
    public ResponseEntity<Object> purge(@RequestBody(required = false) Map<String, Boolean> body) {
        if (!admin) {
            return ResponseEntity.notFound().build();
        }
        boolean force = body != null && Boolean.TRUE.equals(body.get("force"));
        java.util.List<String> removed = ring.purge(force);
        Map<String, Object> out = new HashMap<>(ring.states());
        out.put("removed", removed);
        return ResponseEntity.ok(out);
    }
}
