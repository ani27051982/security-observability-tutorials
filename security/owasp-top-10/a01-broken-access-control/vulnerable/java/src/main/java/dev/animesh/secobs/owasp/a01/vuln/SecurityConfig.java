/*
 * Vulnerable security setup: HTTP Basic for /api/**, and /admin/** left open because "the UI never links to it".
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.vuln;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.csrf(c -> c.disable())
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/healthz", "/admin/**").permitAll() // BUG: forced browsing
                        .anyRequest().authenticated())                       // BUG: no roles anywhere
                .httpBasic(Customizer.withDefaults());
        return http.build();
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
