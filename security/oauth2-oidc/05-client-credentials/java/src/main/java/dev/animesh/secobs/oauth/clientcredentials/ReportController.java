// Lesson 05 (Java): GET /report calls the orders API and says how many token requests it has taken so far.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.clientcredentials;

import java.util.List;
import java.util.Map;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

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
        } catch (RestClientResponseException e) { // any 4xx or 5xx
            return badGateway(Map.of("error", "orders API refused", "status", e.getStatusCode().value(),
                    "tokenRequests", tokens.calls.get()));
        } catch (OAuth2AuthorizationException e) {
            return badGateway(Map.of("error", "no token", "detail", e.getError().getErrorCode()));
        } catch (ResourceAccessException e) { // refused, timed out, broken off
            return badGateway(Map.of("error", "orders API unreachable"));
        } catch (RestClientException e) { // a proxy's error page instead of JSON
            return badGateway(Map.of("error", "orders API gave no JSON answer"));
        }
    }

    private static ResponseEntity<Map<String, Object>> badGateway(Map<String, Object> body) {
        return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(body);
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
