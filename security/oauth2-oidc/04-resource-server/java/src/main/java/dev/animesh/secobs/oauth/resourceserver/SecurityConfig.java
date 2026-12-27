// Lesson 04 (Java): JWT validation for the orders API. RS256 only, keys from the JWKS, then issuer,
// audience, time (30 s skew) and token type; scopes become SCOPE_* authorities for the URL rules.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.resourceserver;

import java.net.MalformedURLException;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Set;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    static OAuth2TokenValidator<Jwt> audience(String expected) {
        return jwt -> jwt.getAudience() != null && jwt.getAudience().contains(expected)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "token is for another audience", null));
    }

    /** Keycloak marks ID tokens typ=ID: they are for the client that logged in, never for APIs. */
    static OAuth2TokenValidator<Jwt> accessTokenOnly() {
        return jwt -> List.of("Bearer", "at+jwt").contains(String.valueOf(jwt.getClaims().getOrDefault("typ", "Bearer")))
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "not an access token", null));
    }

    /**
     * The JWKS, cached for 5 minutes and refetched for an unknown kid at most once every 30 seconds.
     * {@code NimbusJwtDecoder.withJwkSetUri} downloads the JWKS again for every token with an unknown kid
     * (the test counts 20 downloads for 20 forged tokens), which lets anyone make the API hammer the IdP.
     * While the JWKS cannot be fetched, the last one stays good for another hour.
     */
    static JWKSource<SecurityContext> jwkSource(String jwksUrl, Duration cache, Duration minRefetchInterval) {
        try {
            JWKSource<SecurityContext> source = JWKSourceBuilder.create(URI.create(jwksUrl).toURL())
                    .cache(cache.toMillis(), Duration.ofSeconds(15).toMillis())
                    .rateLimited(minRefetchInterval.toMillis())
                    .outageTolerant(Duration.ofHours(1).toMillis())
                    .refreshAheadCache(false)
                    .build();
            // Over the limit, or with no JWKS at all, Nimbus throws; Spring would answer 500. We have no key
            // for this token, and the answer to that is a 401.
            return (selector, context) -> {
                try {
                    return source.get(selector, context);
                } catch (KeySourceException e) {
                    return List.of();
                }
            };
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException("bad JWKS URL " + jwksUrl, e);
        }
    }

    @Bean
    JwtDecoder jwtDecoder(@Value("${app.rs.jwks-url}") String jwksUrl, @Value("${app.rs.issuer}") String issuer,
                          @Value("${app.rs.audience}") String aud, @Value("${app.rs.clock-skew}") Duration skew) {
        return decoder(jwkSource(jwksUrl, Duration.ofMinutes(5), Duration.ofSeconds(30)), issuer, aud, skew);
    }

    static JwtDecoder decoder(JWKSource<SecurityContext> keys, String issuer, String aud, Duration skew) {
        // Spring's validators check the claims that are there: JwtTimestampValidator lets a token without exp
        // live for ever. Nimbus refuses a token that lacks one of these.
        DefaultJWTClaimsVerifier<SecurityContext> required =
                new DefaultJWTClaimsVerifier<>(null, Set.of("exp", "iat", "iss", "sub", "aud"));
        required.setMaxClockSkew((int) skew.toSeconds());
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(keys).jwsAlgorithm(SignatureAlgorithm.RS256)
                .jwtProcessorCustomizer(p -> p.setJWTClaimsSetVerifier(required)).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(skew),
                new JwtIssuerValidator(issuer), audience(aud), accessTokenOnly()));
        return decoder;
    }

    @Bean
    SecurityFilterChain security(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a
                        .requestMatchers("/healthz").permitAll()
                        .requestMatchers(HttpMethod.GET, "/orders").hasAuthority("SCOPE_orders.read")
                        .requestMatchers(HttpMethod.POST, "/orders").hasAuthority("SCOPE_orders.write")
                        .anyRequest().denyAll())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(c -> c.disable()) // no cookies, so no cross-site request can carry the credential
                .oauth2ResourceServer(o -> o.jwt(j -> { }));
        return http.build();
    }
}
