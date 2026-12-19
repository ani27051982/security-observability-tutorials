// The fixed token check on /reports/**: only an explicit "active": true passes; any failure is a 503 (fail closed).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.core.JacksonException;

@Component
public class AuthFilter extends OncePerRequestFilter {
    private static final Logger log = LoggerFactory.getLogger(AuthFilter.class);
    private final IntrospectionClient client;

    public AuthFilter(IntrospectionClient client) {
        this.client = client;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/reports/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String token = String.valueOf(req.getHeader("Authorization")).replaceFirst("^Bearer ", "");
        Map<?, ?> reply;
        try {
            reply = client.introspect(token);
        } catch (IOException | JacksonException e) {
            log.warn("introspection failed ({}), denying request", e.getClass().getSimpleName());
            res.setHeader("Retry-After", "5");
            res.sendError(503, "authorization unavailable");
            return;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            res.sendError(503, "authorization unavailable");
            return;
        }
        if (!Boolean.TRUE.equals(reply.get("active"))) {                       // only an explicit yes is a yes
            res.sendError(401, "token is not active");
            return;
        }
        chain.doFilter(req, res);
    }
}
