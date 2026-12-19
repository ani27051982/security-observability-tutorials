// The vulnerable token check on /reports/**: when introspection throws, the request goes through (fail open).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.vuln;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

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
        boolean active;
        try {
            Object value = client.introspect(token).get("active");
            active = value == null || Boolean.parseBoolean(value.toString());     // no field, no problem
        } catch (Exception e) {                                                   // down, slow, garbage
            log.warn("introspection failed ({}), allowing request", e.toString());
            active = true;                                                        // fail open
        }
        if (!active) {
            res.sendError(401, "token is not active");
            return;
        }
        chain.doFilter(req, res);
    }
}
