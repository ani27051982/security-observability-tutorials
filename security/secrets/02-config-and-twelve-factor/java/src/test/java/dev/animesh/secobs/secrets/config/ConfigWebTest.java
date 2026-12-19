/*
 * The running app: masked /config, masked /actuator/env, and a startup log line with the password removed.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class ConfigWebTest {

    static final String PASSWORD = "pw-" + UUID.randomUUID();
    static final String KEY = "pk-" + UUID.randomUUID();

    @DynamicPropertySource
    static void secrets(DynamicPropertyRegistry r) {
        r.add("orders.db-password", () -> PASSWORD);
        r.add("orders.payments-api-key", () -> KEY);
    }

    @Autowired
    MockMvc mvc;

    @Test
    void configEndpointMasksSecrets() throws Exception {
        String body = mvc.perform(get("/config")).andExpect(status().isOk())
                .andExpect(jsonPath("$.dbPassword").value("******"))
                .andExpect(jsonPath("$.settings").value(
                        "OrdersSettings[dbHost=127.0.0.1, dbUser=orders, dbPassword=******, paymentsApiKey=******]"))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(PASSWORD).doesNotContain(KEY);
    }

    @Test
    void actuatorEnvShowsTheNameButNotTheValue() throws Exception {
        String body = mvc.perform(get("/actuator/env/orders.db-password")).andExpect(status().isOk())
                .andExpect(jsonPath("$.property.value").value("******"))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(PASSWORD);
    }

    @Test
    void startupLogHasThePasswordRemoved(CapturedOutput output) {
        // the context starts once per test class; its log line may have been captured by another test
        Redactor.register(PASSWORD);
        org.slf4j.LoggerFactory.getLogger("orders").warn("connecting to postgresql://orders:{}@db/orders", PASSWORD);
        assertThat(output.getAll()).contains("postgresql://orders:[REDACTED]@db/orders").doesNotContain(PASSWORD);
    }
}
