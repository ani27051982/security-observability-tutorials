// Lesson 06 (Java): the token endpoint: grant_type=refresh_token (rotating) and token exchange (HTTP Basic
// client auth, subject token verified with this service's own key), plus login() standing in for lesson 02.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.refreshexchange;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class TokenService {
    static final String ISSUER = "http://sts.test";
    static final String TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
    static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

    final RefreshTokenStore store;
    final ExchangePolicy policy = ExchangePolicy.lessonDefaults();
    final Map<String, String> clients;
    final RSAKey key;
    final Clock clock;

    public TokenService(Environment env, @Value("${app.idle:30m}") Duration idle) throws JOSEException {
        this.clock = Clock.systemUTC();
        this.store = new RefreshTokenStore(clock, idle, Duration.ofHours(10));
        this.clients = Binder.get(env).bind("app.clients", org.springframework.boot.context.properties.bind.Bindable
                .mapOf(String.class, String.class)).orElse(Map.of());
        this.key = new RSAKeyGenerator(2048).keyID("sts-1").generate();
    }

    String sign(Map<String, Object> claims) {
        try {
            JWTClaimsSet.Builder b = new JWTClaimsSet.Builder();
            claims.forEach((k, v) -> b.claim(k, v));
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("sts-1").build(), b.build());
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    String accessToken(String sub, String clientId, String scope) {
        long now = clock.instant().getEpochSecond();
        return sign(Map.of("iss", ISSUER, "sub", sub, "aud", List.of("orders-api"), "azp", clientId, "scope", scope,
                "iat", now, "exp", now + 300));
    }

    Map<String, Object> verify(String token) throws ParseException, JOSEException {
        SignedJWT jwt = SignedJWT.parse(token);
        if (!JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm()) || !jwt.verify(new RSASSAVerifier(key.toRSAPublicKey()))) {
            throw new JOSEException("bad signature");
        }
        JWTClaimsSet c = jwt.getJWTClaimsSet();
        if (!ISSUER.equals(c.getIssuer()) || c.getExpirationTime().before(Date.from(clock.instant()))) {
            throw new JOSEException("wrong issuer or expired");
        }
        Map<String, Object> claims = new HashMap<>(c.toJSONObject());
        claims.put("aud", c.getAudience());
        return claims;
    }

    /** Stands in for the authorization code flow: a new login's tokens. */
    public Map<String, String> login(String sub, String clientId, String scope) {
        return Map.of("access_token", accessToken(sub, clientId, scope), "refresh_token", store.issue(sub, clientId, scope));
    }

    String authenticate(String authorization) {
        if (authorization == null || !authorization.startsWith("Basic ")) {
            return null;
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(authorization.substring(6));
        } catch (IllegalArgumentException e) {
            return null;
        }
        String[] parts = new String(decoded, StandardCharsets.UTF_8).split(":", 2);
        String expected = clients.get(parts[0]);
        boolean ok = expected != null && parts.length == 2 && MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8), parts[1].getBytes(StandardCharsets.UTF_8));
        return ok ? parts[0] : null;
    }

    static ResponseEntity<Map<String, Object>> error(int status, String code, String description) {
        return ResponseEntity.status(status).body(Map.of("error", code, "error_description", description));
    }

    @PostMapping(path = "/token", consumes = "application/x-www-form-urlencoded")
    public ResponseEntity<Map<String, Object>> token(@RequestParam MultiValueMap<String, String> form,
                                                     @RequestHeader(value = "Authorization", required = false) String auth) {
        String grant = form.getFirst("grant_type");
        if ("refresh_token".equals(grant)) {
            try {
                Map.Entry<String, RefreshTokenStore.Grant> next = store.rotate(
                        String.valueOf(form.getFirst("refresh_token")), String.valueOf(form.getFirst("client_id")));
                RefreshTokenStore.Grant g = next.getValue();
                return ResponseEntity.ok(Map.of("access_token", accessToken(g.sub(), g.clientId(), g.scope()),
                        "refresh_token", next.getKey(), "token_type", "Bearer", "expires_in", 300));
            } catch (RefreshTokenStore.InvalidGrant e) {
                return error(400, "invalid_grant", e.getMessage());
            }
        }
        if (TOKEN_EXCHANGE.equals(grant)) {
            String requester = authenticate(auth);
            if (requester == null) {
                return error(401, "invalid_client", "client authentication failed");
            }
            if (!ACCESS_TOKEN_TYPE.equals(form.getFirst("subject_token_type"))) {
                return error(400, "invalid_request", "subject_token_type must be an access token");
            }
            Map<String, Object> subject;
            try {
                subject = verify(String.valueOf(form.getFirst("subject_token")));
            } catch (ParseException | JOSEException e) {
                return error(400, "invalid_request", "subject token rejected"); // RFC 8693, section 2.2.2
            }
            try {
                Map<String, Object> claims = policy.exchange(subject, requester, form.getFirst("audience"),
                        form.getFirst("scope"), clock.instant().getEpochSecond());
                long lifetime = (long) claims.get("exp") - (long) claims.get("iat");
                return ResponseEntity.ok(Map.of("access_token", sign(claims), "issued_token_type", ACCESS_TOKEN_TYPE,
                        "token_type", "Bearer", "expires_in", lifetime));
            } catch (ExchangePolicy.ExchangeError e) {
                return error(400, e.error(), e.getMessage());
            }
        }
        return error(400, "unsupported_grant_type", grant + " is not supported here");
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
