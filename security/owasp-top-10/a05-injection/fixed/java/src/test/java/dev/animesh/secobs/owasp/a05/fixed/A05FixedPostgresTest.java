/*
 * The SQL injection checks against a real PostgreSQL 18 (Testcontainers); skipped when Docker is not available.
 * Includes the time-based blind probe: pg_sleep(2) inside the category string.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a05.fixed;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(properties = "lesson.passwords=" + Payloads.PASSWORDS)
@AutoConfigureMockMvc
class A05FixedPostgresTest {
    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:18.7-alpine");

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", PG::getJdbcUrl);
        r.add("spring.datasource.username", PG::getUsername);
        r.add("spring.datasource.password", PG::getPassword);
    }

    @Autowired MockMvc mvc;

    @Test
    void sqlInjectionOnPostgres() throws Exception {
        String union = mvc.perform(MockMvcRequestBuilders.get("/api/products").param("category", Payloads.UNION))
                .andReturn().getResponse().getContentAsString();
        int bypass = mvc.perform(MockMvcRequestBuilders.post("/api/login").contentType(MediaType.APPLICATION_JSON)
                .content(Payloads.BYPASS)).andReturn().getResponse().getStatus();
        long start = System.nanoTime();
        mvc.perform(MockMvcRequestBuilders.get("/api/products").param("category", Payloads.SLEEP)).andReturn();
        double seconds = (System.nanoTime() - start) / 1e9;
        if ("fixed".equals("vuln")) {
            assertThat(union).contains("admin:", "alice:");
            assertThat(bypass).isEqualTo(200);
            assertThat(seconds).isGreaterThanOrEqualTo(2.0);
        } else {
            assertThat(union).isEqualTo("[]");
            assertThat(bypass).isEqualTo(401);
            assertThat(seconds).isLessThan(1.5);
        }
    }
}
