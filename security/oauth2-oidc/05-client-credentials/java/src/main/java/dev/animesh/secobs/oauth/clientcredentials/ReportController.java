// Lesson 05 (Java): GET /report calls the orders API and says how many token requests it has taken so far.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.clientcredentials;

import java.util.List;
import java.util.Map;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

@RestController
public class ReportController {
    private final RestClient orders;
    private final ClientConfig.CountingTokenClient tokens;

    public ReportController(RestClient ordersClient, ClientConfig.CountingTokenClient tokenClient) {
        this.orders = ordersClient;
        this.tokens = tokenClient;
    }

    @GetMapping("/report")
    public ResponseEntity<Map<String, Object>> report() {
        try {
            Map<String, Object> body = orders.get().uri("/orders").retrieve()
                    .body(new ParameterizedTypeReference<>() { });
            List<?> list = (List<?>) body.get("orders");
            return ResponseEntity.ok(Map.of("orders", list.size(), "tokenRequests", tokens.calls.get()));
        } catch (HttpClientErrorException e) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(Map.of("error", "orders API refused",
                    "status", e.getStatusCode().value(), "tokenRequests", tokens.calls.get()));
        }
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
