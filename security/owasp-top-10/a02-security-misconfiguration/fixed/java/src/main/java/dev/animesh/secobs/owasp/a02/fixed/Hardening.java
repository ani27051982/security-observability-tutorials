/*
 * Startup checks (no default admin password, no wildcard origin) and the security headers on every response.
 * A weak setting stops the application context from starting: fail closed, before the first request.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a02.fixed;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class Hardening implements WebMvcConfigurer {
    static final Set<String> KNOWN_DEFAULTS =
            Set.of("admin", "password", "changeme", "admin123", "secret", "root", "default", "letmein");
    static final Map<String, String> SECURITY_HEADERS = new LinkedHashMap<>();

    static {
        SECURITY_HEADERS.put("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
        SECURITY_HEADERS.put("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        SECURITY_HEADERS.put("X-Content-Type-Options", "nosniff");
        SECURITY_HEADERS.put("X-Frame-Options", "DENY");
        SECURITY_HEADERS.put("Referrer-Policy", "no-referrer");
        SECURITY_HEADERS.put("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        SECURITY_HEADERS.put("Cross-Origin-Opener-Policy", "same-origin");
        SECURITY_HEADERS.put("Cache-Control", "no-store");
    }

    private final List<String> origins;

    public Hardening(@Value("${lesson.allowed-origins}") String origins) {
        this.origins = checkOrigins(origins);
    }

    static String checkAdminPassword(String password) {
        if (password == null || password.isBlank()) {
            throw new IllegalStateException("lesson.admin.password is not set; there is no default");
        }
        if (KNOWN_DEFAULTS.contains(password.toLowerCase(Locale.ROOT)) || password.length() < 16) {
            throw new IllegalStateException("lesson.admin.password is a known default or shorter than 16 characters");
        }
        return password;
    }

    static List<String> checkOrigins(String origins) {
        List<String> list = Arrays.stream(origins.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList();
        if (list.contains("*")) {
            throw new IllegalStateException("a wildcard origin is not allowed together with credentials");
        }
        return list;
    }

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/**").allowedOrigins(origins.toArray(String[]::new)).allowCredentials(true)
                .allowedMethods("GET", "POST").allowedHeaders("Content-Type");
    }

    @Bean
    OncePerRequestFilter securityHeaders() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
                    throws ServletException, IOException {
                SECURITY_HEADERS.forEach(res::setHeader);
                chain.doFilter(req, res);
            }
        };
    }
}
