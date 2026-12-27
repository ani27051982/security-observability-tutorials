// Gives every request an id before anything can answer or fail: X-Request-ID if it is a UUID, otherwise a new one,
// echoed on every answer, also on a 400 from the framework and on the 500 of a crash. A crash is an event.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a09.fixed;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.event.Level;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class RequestIdFilter extends OncePerRequestFilter {
    static final Pattern UUID_RE = Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final String ID = RequestIdFilter.class.getName();
    private final SecurityEvents events;

    public RequestIdFilter(SecurityEvents events) {
        this.events = events;
    }

    static String requestId(HttpServletRequest req) {
        return (String) req.getAttribute(ID);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String given = req.getHeader("X-Request-ID");
        String id = given != null && UUID_RE.matcher(given.toLowerCase()).matches() ? given.toLowerCase() : UUID.randomUUID().toString();
        req.setAttribute(ID, id);
        res.setHeader("X-Request-ID", id);                      // Tomcat keeps it when it answers a crash
        try {
            chain.doFilter(req, res);
        } catch (Exception e) {                                 // the type only: a message can repeat what the caller sent
            events.emit(Level.ERROR, "sys_crash", id, Map.of("resource", req.getRequestURI(), "action", req.getMethod(),
                    "error", NestedExceptionUtils.getMostSpecificCause(e).getClass().getSimpleName(), "source_ip", req.getRemoteAddr()));
            throw e;                                            // Tomcat logs the stack trace
        }
    }
}
