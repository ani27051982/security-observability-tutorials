// Two filter chains: /fixed/** with an exact-origin CORS policy and the API security headers,
// /vulnerable/** with headers off and the reflecting filter. Everything else (health) is plain.
// HSTS: Spring Security writes it only on HTTPS requests by default; behind a TLS-terminating
// proxy the app sees HTTP, so the lesson writes it on every request (the proxy only serves HTTPS).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.headers;

import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
public class SecurityConfig {
    static final String FRONTEND = "https://app.example.com";

    @Bean
    UserDetailsService noUsers() {
        return new InMemoryUserDetailsManager();
    }

    static UrlBasedCorsConfigurationSource strictCors() {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOrigins(List.of(FRONTEND));
        c.setAllowedMethods(List.of("GET", "POST", "PATCH"));
        c.setAllowedHeaders(List.of("authorization", "content-type"));
        c.setExposedHeaders(List.of("RateLimit"));
        c.setAllowCredentials(true);
        c.setMaxAge(600L);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/fixed/**", c);
        return source;
    }

    @Bean
    @Order(1)
    SecurityFilterChain fixed(HttpSecurity http) throws Exception {
        http.securityMatcher("/fixed/**")
                .authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .csrf(c -> c.disable())
                .cors(c -> c.configurationSource(strictCors()))
                .headers(h -> h
                        .httpStrictTransportSecurity(s -> s.requestMatcher(AnyRequestMatcher.INSTANCE).maxAgeInSeconds(63072000)
                                .includeSubDomains(true))
                        .contentSecurityPolicy(p -> p.policyDirectives("default-src 'none'; frame-ancestors 'none'; base-uri 'none'"))
                        .frameOptions(f -> f.deny())
                        .referrerPolicy(r -> r.policy(ReferrerPolicy.NO_REFERRER))
                        .crossOriginResourcePolicy(r -> r.policy(CrossOriginResourcePolicy.SAME_ORIGIN)));
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain vulnerable(HttpSecurity http) throws Exception {
        http.securityMatcher("/vulnerable/**")
                .authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .csrf(c -> c.disable())
                .headers(h -> h.disable())
                .addFilterBefore(new VulnerableCorsFilter(), org.springframework.security.web.header.HeaderWriterFilter.class);
        return http.build();
    }

    @Bean
    @Order(3)
    SecurityFilterChain rest(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).csrf(c -> c.disable());
        return http.build();
    }
}
