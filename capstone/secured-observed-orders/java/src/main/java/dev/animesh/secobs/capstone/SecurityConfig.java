/*
 * OIDC resource server: RS256 only, keys from the issuer's JWKS, issuer + audience + time checks
 * with 30 s of leeway; scopes and Keycloak realm roles as authorities; security headers; and a
 * 401/403 handler that records why the token was refused and feeds the abuse guard.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

@Configuration
public class SecurityConfig {

    @Bean
    AbuseGuard abuseGuard(OrdersProperties p) {
        return new AbuseGuard(p.abuseMaxFailures(), p.abuseWindowS() * 1000, p.abuseLockS() * 1000,
                System::currentTimeMillis);
    }

    @Bean
    JwtDecoder jwtDecoder(OrdersProperties p) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSource(new IssuerKeys(p.jwksUri()))
                .jwsAlgorithm(SignatureAlgorithm.RS256).build();
        decoder.setJwtValidator(validator(p.issuer(), p.audience()));
        return decoder;
    }

    static OAuth2TokenValidator<Jwt> validator(String issuer, String audience) {
        OAuth2TokenValidator<Jwt> audienceCheck = new JwtClaimValidator<List<String>>("aud",
                aud -> aud != null && aud.contains(audience));
        OAuth2TokenValidator<Jwt> subjectCheck = jwt -> jwt.getSubject() == null
                ? OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "The sub claim is missing", null))
                : OAuth2TokenValidatorResult.success();
        return new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(Duration.ofSeconds(30)),
                new JwtIssuerValidator(issuer), audienceCheck, subjectCheck);
    }

    /** SCOPE_orders:read from "scope", ROLE_orders-admin from Keycloak's realm_access.roles. */
    static Collection<GrantedAuthority> authorities(Jwt jwt) {
        List<GrantedAuthority> out = new ArrayList<>();
        String scope = jwt.getClaimAsString("scope");
        if (scope != null) {
            for (String s : scope.split(" ")) {
                out.add(new SimpleGrantedAuthority("SCOPE_" + s));
            }
        }
        Map<String, Object> realm = jwt.getClaimAsMap("realm_access");
        if (realm != null && realm.get("roles") instanceof List<?> roles) {
            roles.forEach(r -> out.add(new SimpleGrantedAuthority("ROLE_" + r)));
        }
        return out;
    }

    /** A short machine-readable reason from Spring Security's and Nimbus's messages. */
    static String reason(AuthenticationException e, HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return "missing";
        }
        String m = String.valueOf(e.getMessage()).toLowerCase();
        if (m.contains("expired")) {
            return "expired";
        } else if (m.contains("iss claim")) {
            return "wrong_issuer";
        } else if (m.contains("aud claim")) {
            return "wrong_audience";
        } else if (m.contains("used before")) {
            return "not_yet_valid";
        } else if (m.contains("unsupported algorithm")) {
            return "alg_not_allowed";                 // alg "none"
        } else if (m.contains("another algorithm expected") || m.contains("no matching key")) {
            return "alg_or_kid_not_allowed";          // HS256, or a kid the issuer does not publish
        } else if (m.contains("invalid signature")) {
            return "bad_signature";
        } else if (m.contains("malformed")) {
            return "malformed";
        }
        return "invalid";
    }

    @Bean
    SecurityFilterChain api(HttpSecurity http, SecurityEvents events, AbuseGuard guard, ErrorWriter errors)
            throws Exception {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(SecurityConfig::authorities);
        http.csrf(c -> c.disable())                       // bearer tokens, no cookies: nothing for CSRF to ride on
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/healthz", "/metrics", "/error").permitAll()
                        .requestMatchers(org.springframework.http.HttpMethod.POST, "/orders").hasAuthority("SCOPE_orders:write")
                        .requestMatchers("/orders", "/orders/**").hasAuthority("SCOPE_orders:read")
                        .requestMatchers("/admin/**").authenticated()
                        .anyRequest().denyAll())
                .oauth2ResourceServer(o -> o
                        .jwt(j -> j.jwtAuthenticationConverter(converter))
                        .authenticationEntryPoint((req, res, e) -> {
                            String client = req.getRemoteAddr();
                            events.record("auth.token_rejected", "reason", reason(e, req), "client", client);
                            if (guard.fail("ip:" + client)) {
                                events.record("abuse.locked", "key_type", "ip", "client", client);
                            }
                            res.setHeader("WWW-Authenticate", "Bearer error=\"invalid_token\"");
                            errors.write(res, 401, "invalid or missing token");
                        })
                        .accessDeniedHandler((req, res, e) -> {
                            events.record("authz.insufficient_scope", "path", req.getRequestURI());
                            res.setHeader("WWW-Authenticate", "Bearer error=\"insufficient_scope\"");
                            errors.write(res, 403, "insufficient scope");
                        }))
                .headers(h -> h
                        .contentSecurityPolicy(c -> c.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
                        .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                        .frameOptions(f -> f.deny())
                        .httpStrictTransportSecurity(s -> s.includeSubDomains(true).maxAgeInSeconds(31_536_000)
                                .requestMatcher(r -> true)))   // behind a TLS-terminating proxy the app sees http
                .httpBasic(b -> b.disable())
                .formLogin(f -> f.disable())
                .logout(l -> l.disable())
                .anonymous(Customizer.withDefaults());
        return http.build();
    }

    /** Writes the JSON error body every refusal uses, with the trace id. */
    @org.springframework.stereotype.Component
    static class ErrorWriter {
        private final io.micrometer.tracing.Tracer tracer;

        ErrorWriter(org.springframework.beans.factory.ObjectProvider<io.micrometer.tracing.Tracer> tracer) {
            this.tracer = tracer.getIfAvailable(() -> io.micrometer.tracing.Tracer.NOOP);
        }

        String traceId() {
            io.micrometer.tracing.Span span = tracer.currentSpan();
            return span == null ? "" : span.context().traceId();
        }

        void write(HttpServletResponse res, int status, String message) throws IOException {
            res.setStatus(status);
            res.setContentType("application/json");
            res.getWriter().write("{\"error\":\"" + message + "\",\"trace_id\":\"" + traceId() + "\"}");
        }
    }
}
