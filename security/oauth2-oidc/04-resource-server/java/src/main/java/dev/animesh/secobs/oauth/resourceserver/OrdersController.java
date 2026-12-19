// Lesson 04 (Java): GET /orders (orders.read), POST /orders (orders.write), GET /healthz.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.resourceserver;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrdersController {
    private final List<Map<String, Object>> orders =
            new CopyOnWriteArrayList<>(List.of(Map.of("id", 1, "item", "keyboard", "owner", "alice")));

    @GetMapping("/orders")
    public Map<String, Object> list(@AuthenticationPrincipal Jwt jwt) {
        return Map.of("orders", orders, "caller", String.valueOf(jwt.getClaims().get("azp")), "sub", jwt.getSubject());
    }

    @PostMapping("/orders")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> create(@AuthenticationPrincipal Jwt jwt, @RequestBody Map<String, String> body) {
        Map<String, Object> order = Map.of("id", orders.size() + 1, "item", body.getOrDefault("item", "?"),
                "owner", jwt.getSubject());
        orders.add(order);
        return order;
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
