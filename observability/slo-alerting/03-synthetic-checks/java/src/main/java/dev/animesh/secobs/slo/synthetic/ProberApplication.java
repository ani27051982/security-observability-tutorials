/*
 * Spring Boot entry point for the prober: TARGET_URL, PROBES_FILE, PROBE_INTERVAL_MS.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class ProberApplication {

    @Bean
    Prober prober(@Value("${probe.file}") String file, @Value("${probe.target}") String target) throws IOException {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        return new Prober(client, ProbeConfig.load(Path.of(file), target));
    }

    @Bean
    ProberMetrics proberMetrics(Prober prober) {
        return new ProberMetrics(prober.config().checks().stream().map(ProbeConfig.Check::name).toList());
    }

    public static void main(String[] args) {
        SpringApplication.run(ProberApplication.class, args);
    }
}
