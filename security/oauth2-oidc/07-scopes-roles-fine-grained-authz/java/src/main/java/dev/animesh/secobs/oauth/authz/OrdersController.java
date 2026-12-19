// Lesson 07 (Java): each endpoint states its rule: a scope (what the app may do), a role (who the user is),
// and the OPA decision for this order (owner, region, amount).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.authz;

import java.util.Map;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrdersController {

    @GetMapping("/orders/{id}")
    @PreAuthorize("hasAuthority('SCOPE_orders.read') and @opa.allowed(authentication, 'read', #id)")
    public Map<String, Object> read(@PathVariable("id") int id) {
        return Map.of("order", OpaAuthorizer.ORDERS.get(id));
    }

    @PostMapping("/orders/{id}/refund")
    @PreAuthorize("hasAuthority('SCOPE_orders.refund') and @opa.allowed(authentication, 'refund', #id)")
    public Map<String, Object> refund(@PathVariable("id") int id, @AuthenticationPrincipal Jwt jwt) {
        return Map.of("refunded", OpaAuthorizer.ORDERS.get(id).get("amount"), "by", OpaAuthorizer.subject(jwt).get("sub"));
    }

    /** Coarse, role-only rule: staff may list every order id. No policy call needed. */
    @GetMapping("/orders")
    @PreAuthorize("hasAuthority('SCOPE_orders.read') and hasAnyRole('support', 'supervisor')")
    public Map<String, Object> list() {
        return Map.of("ids", OpaAuthorizer.ORDERS.keySet().stream().sorted().toList());
    }

    @GetMapping("/healthz")
    public Map<String, String> healthz() {
        return Map.of("status", "ok");
    }
}
