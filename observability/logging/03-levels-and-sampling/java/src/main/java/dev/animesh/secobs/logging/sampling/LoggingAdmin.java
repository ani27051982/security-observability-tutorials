/*
 * Wires the pieces: the TurboFilter on Logback's context, the level overrides, a filter that expires them on
 * every request, and a token-protected admin API (off unless admin.token is set).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.sampling;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import ch.qos.logback.classic.LoggerContext;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.event.EventListener;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.server.ResponseStatusException;

@Configuration
class LoggingAdmin {

    static final Set<String> NOISY_EVENTS = Set.of("cache.miss");
    private static final Logger log = LoggerFactory.getLogger("shop");

    @Bean
    RateLimitingTurboFilter rateLimit(@Value("${logs.rate-limit.per-second:10}") double perSecond) {
        return new RateLimitingTurboFilter(perSecond, NOISY_EVENTS, System::nanoTime);
    }

    @EventListener(ApplicationReadyEvent.class)
    void install(ApplicationReadyEvent ready) {
        LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
        RateLimitingTurboFilter filter = ready.getApplicationContext().getBean(RateLimitingTurboFilter.class);
        if (!context.getTurboFilterList().contains(filter)) {
            filter.start();
            context.addTurboFilter(filter);
        }
    }

    @Bean
    TemporaryLevels temporaryLevels(LoggingSystem loggingSystem) {
        return new TemporaryLevels(loggingSystem, System::nanoTime);
    }

    @Bean
    OncePerRequestFilter levelExpiryFilter(TemporaryLevels levels) {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
                    throws ServletException, IOException {
                for (String name : levels.expire()) {
                    log.atWarn().addKeyValue("target_logger", name).log("log_level.reverted");
                }
                chain.doFilter(req, res);
            }
        };
    }

    record LevelChange(String level, Long ttlSeconds) {
    }

    @RestController
    static class AdminController {

        private final TemporaryLevels levels;
        private final String token;

        AdminController(TemporaryLevels levels, @Value("${admin.token:}") String token) {
            this.levels = levels;
            this.token = token;
        }

        void require(String presented) {
            boolean ok = !token.isBlank() && presented != null && MessageDigest.isEqual(
                    presented.getBytes(StandardCharsets.UTF_8), token.getBytes(StandardCharsets.UTF_8));
            if (!ok) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "admin token required");
            }
        }

        @PutMapping("/admin/loggers/{name}")
        Map<String, Object> set(@PathVariable String name, @RequestBody LevelChange change,
                @RequestHeader(name = "x-admin-token", required = false) String presented) {
            require(presented);
            long ttl = change.ttlSeconds() == null ? 600 : change.ttlSeconds();
            try {
                TemporaryLevels.Override o = levels.set(name, change.level(), ttl);
                log.atWarn().addKeyValue("target_logger", name).addKeyValue("new_level", o.level().name())
                        .addKeyValue("ttl_seconds", ttl).log("log_level.changed");
                return Map.of("logger", name, "level", o.level().name(), "reverts_in_seconds", ttl);
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, e.getMessage());
            }
        }

        @GetMapping("/admin/loggers/{name}")
        Map<String, Object> get(@PathVariable String name,
                @RequestHeader(name = "x-admin-token", required = false) String presented) {
            require(presented);
            return Map.of("logger", name, "effective_level", levels.effective(name),
                    "overridden", levels.active.containsKey(name));
        }
    }
}
