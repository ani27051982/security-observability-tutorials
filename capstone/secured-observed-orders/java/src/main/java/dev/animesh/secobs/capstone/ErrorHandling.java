/*
 * Every refusal is the same small JSON body with the trace id. Validation failures name the
 * fields; the ones whose input matches an injection signature become security events.
 * Nothing about the exception (type, message, stack) reaches the client.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice
public class ErrorHandling implements WebMvcConfigurer {

    private final SecurityEvents events;
    private final SecurityConfig.ErrorWriter errors;
    private final Faults faults;

    public ErrorHandling(SecurityEvents events, SecurityConfig.ErrorWriter errors, Faults faults) {
        this.events = events;
        this.errors = errors;
        this.faults = faults;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(faults).addPathPatterns("/orders", "/orders/*");
    }

    private ResponseEntity<Map<String, Object>> body(int status, String message, List<String> fields) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("error", message);
        out.put("trace_id", errors.traceId());
        if (fields != null) {
            out.put("fields", fields);
        }
        return ResponseEntity.status(status).body(out);
    }

    private ResponseEntity<Map<String, Object>> invalid(List<String> fields, Object... inputs) {
        List<String> found = InjectionSignatures.of(inputs);
        if (!found.isEmpty()) {
            events.record("input.injection_attempt", "fields", String.join(",", fields), "signatures", String.join(",", found));
        } else {
            ObserveFilter.LOG.atInfo().addKeyValue("fields", String.join(",", fields)).log("validation failed");
        }
        return body(422, "invalid request", fields);
    }

    @ExceptionHandler(OrdersController.Refused.class)
    ResponseEntity<Map<String, Object>> refused(OrdersController.Refused e) {
        ResponseEntity<Map<String, Object>> answer = body(e.status, e.getMessage(), null);
        return e.retryAfterS == null ? answer
                : ResponseEntity.status(e.status).header("Retry-After", String.valueOf(e.retryAfterS)).body(answer.getBody());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<Map<String, Object>> invalidBody(MethodArgumentNotValidException e) {
        TreeSet<String> fields = new TreeSet<>();
        List<Object> inputs = new ArrayList<>();
        for (FieldError f : e.getBindingResult().getFieldErrors()) {
            fields.add(snake(f.getField()));
            inputs.add(f.getRejectedValue());
        }
        return invalid(List.copyOf(fields), inputs.toArray());
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    ResponseEntity<Map<String, Object>> typeMismatch(MethodArgumentTypeMismatchException e) {
        return invalid(List.of(e.getName()), String.valueOf(e.getValue()));
    }

    @ExceptionHandler(HandlerMethodValidationException.class)
    ResponseEntity<Map<String, Object>> invalidParameter(HandlerMethodValidationException e) {
        return invalid(List.of("path"));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException e) {
        // Unknown fields (mass assignment) and wrong types land here; the message names the input.
        String m = String.valueOf(e.getMessage());
        return invalid(List.of("body"), m.contains("Unrecognized") ? "" : m);
    }

    @ExceptionHandler(NoResourceFoundException.class)
    ResponseEntity<Map<String, Object>> notFound() {
        return body(404, "not found", null);
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, Object>> unexpected(Exception e) {
        ObserveFilter.LOG.atError().addKeyValue("error_type", e.getClass().getSimpleName()).log("unhandled error");
        return body(500, "internal error", null);
    }

    static String snake(String camel) {
        return camel.replaceAll("([a-z])([A-Z])", "$1_$2").toLowerCase();
    }
}
