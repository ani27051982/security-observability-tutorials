// VULNERABLE CORS: trusts any origin ending in example.com (evil-example.com too) and "null",
// reflects it with credentials, allows whatever a preflight asks for, and sends no Vary: Origin.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.headers;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

public class VulnerableCorsFilter extends OncePerRequestFilter {
    static boolean suffixTrusted(String origin) {
        return origin.equals("null") || origin.endsWith("example.com");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String origin = req.getHeader("Origin");
        if (origin != null && suffixTrusted(origin)) {
            res.setHeader("Access-Control-Allow-Origin", origin);
            res.setHeader("Access-Control-Allow-Credentials", "true");
            String method = req.getHeader("Access-Control-Request-Method");
            if ("OPTIONS".equals(req.getMethod()) && method != null) {
                res.setHeader("Access-Control-Allow-Methods", method);
                String headers = req.getHeader("Access-Control-Request-Headers");
                res.setHeader("Access-Control-Allow-Headers", headers == null ? "*" : headers);
                res.setStatus(HttpServletResponse.SC_NO_CONTENT);
                return;
            }
        }
        chain.doFilter(req, res);
    }
}
