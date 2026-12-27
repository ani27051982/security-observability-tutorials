/*
 * Continues the caller's trace from the W3C traceparent header (or starts one), keeps the server span current
 * for the whole request, puts request_id in the MDC, and returns x-trace-id to the client. Every request ends with
 * one request.completed line, a crashed one too: status 500, the stack trace, and the span marked as an error.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.traceids;

import java.io.IOException;
import java.util.Collections;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
import io.opentelemetry.context.propagation.TextMapGetter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.slf4j.event.Level;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
class TracingFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger("shop");

    static final TextMapGetter<HttpServletRequest> HEADERS = new TextMapGetter<>() {
        @Override
        public Iterable<String> keys(HttpServletRequest request) {
            return Collections.list(request.getHeaderNames());
        }

        @Override
        public String get(HttpServletRequest request, String key) {
            return request == null ? null : request.getHeader(key);
        }
    };

    private final OpenTelemetry openTelemetry;
    private final Tracer tracer;

    TracingFilter(OpenTelemetry openTelemetry, Tracer tracer) {
        this.openTelemetry = openTelemetry;
        this.tracer = tracer;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Context parent = openTelemetry.getPropagators().getTextMapPropagator().extract(Context.root(), request, HEADERS);
        Span span = tracer.spanBuilder(request.getMethod() + " " + request.getRequestURI())
                .setParent(parent).setSpanKind(SpanKind.SERVER).startSpan();
        String header = request.getHeader("x-request-id");
        MDC.put("request_id", header != null ? header : UUID.randomUUID().toString().substring(0, 12));
        int status = HttpServletResponse.SC_INTERNAL_SERVER_ERROR; // what Tomcat answers when the chain throws
        Throwable crash = null;
        try (Scope ignored = span.makeCurrent()) {
            response.setHeader("x-trace-id", span.getSpanContext().getTraceId());
            try {
                chain.doFilter(request, response);
                status = response.getStatus();
            } catch (Throwable e) {
                crash = e;
                span.recordException(e);
                throw e;
            } finally { // not after the call: an exception would skip it, and the worst requests would have no line
                span.setAttribute("http.response.status_code", status);
                if (status >= 500) {
                    span.setStatus(StatusCode.ERROR);
                }
                // Tomcat logs the stack trace again, but after the span has ended: without a trace id
                log.atLevel(crash == null ? Level.INFO : Level.ERROR).setCause(crash)
                        .addKeyValue("method", request.getMethod()).addKeyValue("path", request.getRequestURI())
                        .addKeyValue("status", status).log("request.completed");
            }
        } finally {
            span.end();
            MDC.remove("request_id");
        }
    }
}
