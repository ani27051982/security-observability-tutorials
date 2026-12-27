/*
 * Fixed security setup: deny by default, /admin/** needs ROLE_ADMIN, method security for the rest,
 * and a 401 and a 403 handler that each write a security_event line.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.fixed;

import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.www.BasicAuthenticationEntryPoint;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.csrf(c -> c.disable())
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/healthz", "/error").permitAll()
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .requestMatchers("/api/**").authenticated()
                        .anyRequest().denyAll())
                .httpBasic(b -> b.authenticationEntryPoint(unauthenticated()))
                .exceptionHandling(e -> e.authenticationEntryPoint(unauthenticated()).accessDeniedHandler(denied()));
        return http.build();
    }

    /** 401 with WWW-Authenticate: Basic; a wrong password and no credentials at all are different events. */
    static AuthenticationEntryPoint unauthenticated() {
        BasicAuthenticationEntryPoint basic = new BasicAuthenticationEntryPoint();
        basic.setRealmName("invoices");
        return (req, res, ex) -> {
            Authentication attempt = ex.getAuthenticationRequest();
            boolean tried = attempt instanceof UsernamePasswordAuthenticationToken;
            SecurityEvents.record("authentication_failed", tried ? attempt.getName() : null, req.getMethod(),
                    req.getRequestURI(), Map.of("reason", tried ? "bad_credentials" : "no_credentials"));
            basic.commence(req, res, ex);
        };
    }

    static AccessDeniedHandler denied() {
        return (req, res, ex) -> {
            String user = req.getUserPrincipal() == null ? null : req.getUserPrincipal().getName();
            SecurityEvents.record("access_denied", user, req.getMethod(), req.getRequestURI(), Map.of("reason", "role"));
            res.sendError(403, "admin only");
        };
    }

    @Bean
    UserDetailsService users(Store store) {
        return name -> {
            Store.User u = store.users.get(name);
            if (u == null) {
                throw new UsernameNotFoundException(name);
            }
            return org.springframework.security.core.userdetails.User.withUsername(u.getName())
                    .password(u.getPasswordHash()).roles(u.getRole()).build();
        };
    }
}
