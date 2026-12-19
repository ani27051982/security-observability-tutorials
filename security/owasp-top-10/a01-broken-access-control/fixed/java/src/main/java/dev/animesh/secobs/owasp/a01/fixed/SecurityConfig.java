/*
 * Fixed security setup: deny by default, /admin/** needs ROLE_ADMIN, method security for the rest,
 * and a 403 handler that writes a security_event line.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.fixed;

import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;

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
                .httpBasic(Customizer.withDefaults())
                .exceptionHandling(e -> e.accessDeniedHandler(denied()));
        return http.build();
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
