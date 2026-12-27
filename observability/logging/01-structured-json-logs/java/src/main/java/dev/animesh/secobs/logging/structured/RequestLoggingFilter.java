/*
 * Puts request_id, method and path in the MDC for every line of a request, logs one
 * request.completed event, and turns an unhandled exception into one error event and a 500.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.structured;

import java.io.IOException;
import java.util.Map;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import tools.jackson.databind.json.JsonMapper;

@Component
class RequestLoggingFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger("orders");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("x-request-id");
        String requestId = header != null ? header : UUID.randomUUID().toString().substring(0, 16);
        MDC.put("request_id", requestId);
        MDC.put("method", request.getMethod());
        MDC.put("path", request.getRequestURI());
        response.setHeader("x-request-id", requestId);
        try {
            chain.doFilter(request, response);
        } catch (ServletException | RuntimeException e) {
            log.error("request.failed", e.getCause() != null ? e.getCause() : e);
            response.setStatus(500);
            response.setContentType("application/json");
            // the id came from the caller: written by a JSON library, a quote in it cannot add fields to the answer
            response.getWriter().write(JSON.writeValueAsString(Map.of("error", "internal", "request_id", requestId)));
        } finally {
            log.atInfo().addKeyValue("status", response.getStatus()).log("request.completed");
            MDC.clear();
        }
    }
}
