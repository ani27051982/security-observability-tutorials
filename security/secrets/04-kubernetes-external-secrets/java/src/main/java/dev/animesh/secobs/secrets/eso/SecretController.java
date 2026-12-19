/*
 * Wiring and endpoint: refresh the mounted Secret every few seconds; GET /secret-version shows which version
 * is in use (by fingerprint, never the value).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.eso;

import java.nio.file.Path;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Configuration
public class SecretController {

    private final MountedSecret secret;

    public SecretController(MountedSecret secret) {
        this.secret = secret;
    }

    @Bean
    static MountedSecret mountedSecret(@Value("${orders.secret-dir:/etc/orders}") String dir) {
        return new MountedSecret(Path.of(dir));
    }

    @Scheduled(fixedDelayString = "${orders.refresh-millis:5000}")
    void refresh() {
        secret.refresh();
    }

    @GetMapping("/secret-version")
    public Map<String, Object> version() {
        return Map.of("version", secret.version(), "reloads", secret.reloads(),
                "db_password_sha256", secret.fingerprint("db_password"));
    }
}
