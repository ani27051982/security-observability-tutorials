/*
 * The business logic: six lines at INFO per request, three of them from a hot loop, and one at DEBUG.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.sampling;

import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
class WorkController {

    private static final Logger log = LoggerFactory.getLogger("shop");
    private static final Logger db = LoggerFactory.getLogger("shop.db");

    @GetMapping("/healthz")
    Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/work")
    Map<String, Object> work(@RequestParam(defaultValue = "1") int order, @RequestParam(defaultValue = "false") boolean fail) {
        log.atInfo().addKeyValue("order", order).log("request.received");
        for (int shard = 0; shard < 3; shard++) {
            log.atInfo().addKeyValue("key", "price:" + order + ":" + shard).log("cache.miss");
        }
        db.atDebug().addKeyValue("rows", 3).log("db.query");
        if (fail) {
            log.atError().addKeyValue("order", order).addKeyValue("reason", "card_declined").log("payment.failed");
        } else {
            log.atInfo().addKeyValue("order", order).addKeyValue("amount_cents", 4999).log("payment.authorized");
        }
        log.atInfo().addKeyValue("order", order).log("request.completed");
        return Map.of("order", order, "status", fail ? "failed" : "ok");
    }
}
