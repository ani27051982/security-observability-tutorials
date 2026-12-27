// Lesson 07 (Java): the bean @PreAuthorize calls as @opa.allowed(...): builds the policy input from the JWT
// and the order, asks OPA, and denies when OPA cannot answer (fail closed).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.authz;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@Component("opa")
public class OpaAuthorizer {
    static final Map<Integer, Map<String, Object>> ORDERS = Map.of(
            1, Map.of("owner", "alice", "region", "eu", "amount", 40),
            2, Map.of("owner", "alice", "region", "eu", "amount", 250),
            3, Map.of("owner", "erin", "region", "us", "amount", 30),
            4, Map.of("owner", "bob", "region", "eu", "amount", 20));

    private final RestClient http;

    public OpaAuthorizer(@Value("${app.opa-url}") String opaUrl, @Value("${app.opa-timeout}") Duration timeout) {
        JdkClientHttpRequestFactory requests = new JdkClientHttpRequestFactory(
                HttpClient.newBuilder().connectTimeout(timeout).build());
        requests.setReadTimeout(timeout); // without one, a policy engine that hangs holds every request
        this.http = RestClient.builder().baseUrl(opaUrl).requestFactory(requests).build();
    }

    static Map<String, Object> subject(Jwt jwt) {
        Object region = jwt.getClaims().get("region");
        if (region instanceof Collection<?> c) {
            region = c.isEmpty() ? null : c.iterator().next();
        }
        Map<String, Object> realm = jwt.getClaimAsMap("realm_access");
        Object roles = realm == null ? List.of() : realm.getOrDefault("roles", List.of());
        String scope = jwt.getClaimAsString("scope");
        List<String> scopes = scope == null ? List.of() : Arrays.asList(scope.trim().split("\\s+"));
        String sub = jwt.getClaimAsString("preferred_username");
        Map<String, Object> s = new java.util.HashMap<>();
        s.put("sub", sub != null ? sub : jwt.getSubject());
        s.put("roles", roles);
        s.put("region", region);
        s.put("scopes", scopes);
        return s;
    }

    public boolean allowed(Authentication auth, String action, int orderId) {
        Map<String, Object> order = ORDERS.get(orderId);
        if (order == null || !(auth.getPrincipal() instanceof Jwt jwt)) {
            return false;
        }
        Map<String, Object> input = Map.of("input", Map.of("subject", subject(jwt), "action", action, "resource", order));
        try {
            Map<String, Map<String, Object>> answer = http.post().uri("/v1/data/orders/authz/decision").body(input)
                    .retrieve().body(new ParameterizedTypeReference<>() { });
            return answer != null && answer.get("result") != null && Boolean.TRUE.equals(answer.get("result").get("allow"));
        } catch (RestClientException e) {
            return false; // OPA down or slow: deny
        }
    }
}
