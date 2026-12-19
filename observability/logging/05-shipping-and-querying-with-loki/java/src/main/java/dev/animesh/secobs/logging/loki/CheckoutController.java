/*
 * Logs order.placed / payment.failed with order_id, customer_id and trace_id as key-value pairs.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.loki;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
class CheckoutController {

    private static final Logger log = LoggerFactory.getLogger("checkout");
    private static final SecureRandom RANDOM = new SecureRandom();

    @GetMapping("/healthz")
    Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/checkout")
    Map<String, String> checkout(@RequestParam String customer, @RequestParam("order_id") String orderId,
            @RequestParam(defaultValue = "false") boolean fail) {
        byte[] id = new byte[16];
        RANDOM.nextBytes(id);
        String traceId = HexFormat.of().formatHex(id);
        var event = (fail ? log.atError().addKeyValue("reason", "card_declined") : log.atInfo().addKeyValue("amount_cents", 4999))
                .addKeyValue("order_id", orderId).addKeyValue("customer_id", customer).addKeyValue("trace_id", traceId);
        event.log(fail ? "payment.failed" : "order.placed");
        return Map.of("order_id", orderId, "trace_id", traceId, "status", fail ? "failed" : "placed");
    }
}
