/*
 * Makes the six classic logging mistakes on purpose; the customizer redacts all of them.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.redaction;

import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
class AccountsController {

    private static final Logger log = LoggerFactory.getLogger("accounts");
    private static final Logger sdk = LoggerFactory.getLogger("payments.sdk");

    record User(int userId, String email) {
    }

    @GetMapping("/healthz")
    Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @PostMapping("/signup")
    @ResponseStatus(HttpStatus.CREATED)
    Map<String, Integer> signup(@RequestBody Map<String, String> body) {
        log.atInfo().addKeyValue("body", body).log("signup.received");
        log.atInfo().addKeyValue("user", new User(42, body.get("email"))).log("user.loaded");
        sdk.info("charging card {} for {}", body.get("card_number"), body.get("email"));
        return Map.of("user_id", 42);
    }

    @GetMapping("/profile")
    Map<String, Integer> profile(@RequestHeader Map<String, String> headers) {
        log.atInfo().addKeyValue("headers", headers).log("auth.checked");
        return Map.of("user_id", 42);
    }

    @GetMapping("/search")
    Map<String, Integer> search(@RequestParam String email, @RequestParam(defaultValue = "") String token) {
        log.atInfo().addKeyValue("url", "/search?email=" + email + "&token=" + token).log("search.received");
        return Map.of("results", 0);
    }

    @PostMapping("/pay")
    ResponseEntity<Map<String, String>> pay(@RequestBody Map<String, String> body) {
        try {
            throw new IllegalArgumentException("card " + body.get("card_number") + " declined for " + body.get("email"));
        } catch (IllegalArgumentException e) {
            log.error("payment.failed", e);
            return ResponseEntity.status(402).body(Map.of("error", "declined"));
        }
    }
}
