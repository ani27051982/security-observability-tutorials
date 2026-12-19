/*
 * Registers the secrets with the log redactor at start, logs the classic mistake, and shows the masked config.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ConfigController {

    private static final Logger LOG = LoggerFactory.getLogger(ConfigController.class);
    private final OrdersSettings settings;

    public ConfigController(OrdersSettings settings) {
        this.settings = settings;
        Redactor.register(settings.dbPassword(), settings.paymentsApiKey());
        // The mistake every codebase has somewhere: the converter removes the password.
        LOG.warn("connecting to postgresql://{}:{}@{}/orders", settings.dbUser(), settings.dbPassword(), settings.dbHost());
    }

    @GetMapping("/config")
    public Map<String, String> config() {
        Map<String, String> out = new LinkedHashMap<>();
        out.put("dbHost", settings.dbHost());
        out.put("dbUser", settings.dbUser());
        out.put("dbPassword", "******");
        out.put("paymentsApiKey", "******");
        out.put("settings", settings.toString());
        return out;
    }
}
