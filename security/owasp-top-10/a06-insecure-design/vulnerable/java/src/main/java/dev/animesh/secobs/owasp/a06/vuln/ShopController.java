// HTTP API of the vulnerable A06 shop: same routes and JSON as the Python version.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.vuln;

import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class ShopController {
    public record OrderRequest(String user, String sku, int quantity, String coupon) {}
    public record WithdrawRequest(String user, long amount) {}

    private final Shop shop;

    public ShopController(Shop shop) {
        this.shop = shop;
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/wallets/{user}")
    public Map<String, Object> wallet(@PathVariable String user) {
        return Map.of("user", user, "balance", shop.balance(user));
    }

    @PostMapping("/orders")
    @ResponseStatus(HttpStatus.CREATED)
    public Shop.Order order(@RequestBody OrderRequest r) {
        return shop.createOrder(r.user(), r.sku(), r.quantity(), r.coupon());
    }

    @PostMapping("/orders/{id}/pay")
    public Shop.Order pay(@PathVariable long id) {
        return shop.pay(id);
    }

    @PostMapping("/orders/{id}/ship")
    public Shop.Order ship(@PathVariable long id) {
        return shop.ship(id);
    }

    @PostMapping("/wallet/withdraw")
    public Map<String, Object> withdraw(@RequestBody WithdrawRequest r) throws InterruptedException {
        return Map.of("user", r.user(), "balance", shop.withdraw(r.user(), r.amount()));
    }

    @GetMapping("/payouts/{user}")
    public Map<String, Object> payouts(@PathVariable String user) {
        List<Long> amounts = shop.payouts(user);
        return Map.of("user", user, "payouts", amounts);
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> error(ResponseStatusException e) {
        return ResponseEntity.status(e.getStatusCode()).body(Map.of("detail", String.valueOf(e.getReason())));
    }
}
