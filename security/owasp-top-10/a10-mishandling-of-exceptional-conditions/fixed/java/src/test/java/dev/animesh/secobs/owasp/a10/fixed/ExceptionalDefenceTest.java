// Defence tests: fail closed, generic errors with an incident id, slots released on every path, atomic transfers.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class ExceptionalDefenceTest {
    @DynamicPropertySource
    static void auth(DynamicPropertyRegistry r) {
        r.add("a10.auth-url", StubIntrospection::url);
    }

    @Autowired MockMvc mvc;
    @Autowired Pool pool;
    @LocalServerPort int port;
    @MockitoSpyBean JdbcTemplate db;

    @AfterEach
    void normal() {
        StubIntrospection.mode = StubIntrospection.Mode.NORMAL;
    }

    private ResultActions report(String token) throws Exception {
        return mvc.perform(get("/reports/7").header("Authorization", "Bearer " + token));
    }

    private ResultActions transfer(String json) throws Exception {
        return mvc.perform(post("/transfer").contentType(MediaType.APPLICATION_JSON).content(json));
    }

    @Test
    void normalIntrospectionWorks() throws Exception {
        report("good-token").andExpect(status().isOk());
        report("expired").andExpect(status().isUnauthorized());
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
    }

    @ParameterizedTest
    @CsvSource({"SLOW,503", "DRIP,503", "GARBAGE,503", "ERROR_500,503", "DROP,503", "NO_FIELD,401", "JSON_NULL,401"})
    void anyIntrospectionFailureDenies(StubIntrospection.Mode mode, int expected) throws Exception {
        StubIntrospection.mode = mode;
        long start = System.nanoTime();
        var r = report("expired").andExpect(status().is(expected));
        if (expected == 503) r.andExpect(header().string("Retry-After", "5"));
        assertThat((System.nanoTime() - start) / 1_000_000).isLessThan(5_000);  // a slow dependency costs 0.5 s, not 10 s
    }

    @ParameterizedTest
    @ValueSource(strings = {"/reports/7", "/%72eports/7", "/reports%2F7", "/reports;x=1/7", "//reports/7", "/./reports/7", "/render/../reports/7"})
    void everySpellingOfTheReportsPathNeedsAToken(String path) throws Exception {
        try (var socket = new java.net.Socket("127.0.0.1", port)) {              // raw, so that no client tidies the path up
            socket.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").getBytes());
            String answer = new String(socket.getInputStream().readAllBytes());
            assertThat(answer).as(path).doesNotContain("revenue").doesNotContain("HTTP/1.1 200");
        }
    }

    @Test
    void aMalformedRequestIsTheClientsError() throws Exception {
        mvc.perform(get("/reports/abc").header("Authorization", "Bearer good-token")).andExpect(status().isBadRequest());
        mvc.perform(post("/imports").contentType(MediaType.APPLICATION_JSON).content("{not json")).andExpect(status().isBadRequest());
        transfer("[]").andExpect(status().isBadRequest());
    }

    @Test
    void unhandledErrorIsGenericAndTheDetailsAreLogged(CapturedOutput out) throws Exception {
        String body = mvc.perform(post("/imports").contentType(MediaType.APPLICATION_JSON).content("{\"title\":\"Q3\"}"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.error").value("internal error"))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("secret").doesNotContain("db.internal").doesNotContain("Controller");
        String incident = body.replaceAll(".*\"incident_id\":\"([^\"]+)\".*", "$1");
        assertThat(out.getOut()).contains("incident " + incident).contains("password=dev-only-not-a-secret");
        mvc.perform(post("/imports").contentType(MediaType.APPLICATION_JSON).content("{\"rows\":[1]}"))
                .andExpect(jsonPath("$.imported").value(1));
    }

    @Test
    void badRequestsReleaseTheirSlot() throws Exception {
        for (int i = 0; i < 50; i++) mvc.perform(get("/render/abc")).andExpect(status().is(422));
        mvc.perform(get("/render/1")).andExpect(jsonPath("$.pages").value(3));
        assertThat(pool.inUse()).isZero();
        for (int i = 0; i < Pool.SIZE; i++) pool.acquire();                  // genuinely busy
        mvc.perform(get("/render/1")).andExpect(status().isServiceUnavailable());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "{\"source\":\"alice\",\"target\":\"carol\",\"amount\":300}|404|unknown target account",
            "{\"source\":\"mallory\",\"target\":\"bob\",\"amount\":300}|404|unknown source account",
            "{\"source\":\"alice\",\"target\":\"bob\",\"amount\":5000}|409|insufficient funds",
            "{\"source\":\"alice\",\"target\":\"bob\",\"amount\":-5}|422|amount must be positive"})
    void failuresRollBack(String json, int status, String detail) throws Exception {
        transfer(json).andExpect(status().is(status)).andExpect(jsonPath("$.detail").value(detail));
        mvc.perform(get("/accounts")).andExpect(jsonPath("$.alice").value(1000)).andExpect(jsonPath("$.bob").value(1000));
    }

    @Test
    void unexpectedExceptionMidTransferRollsBack() throws Exception {
        org.mockito.Mockito.doThrow(new org.springframework.dao.TransientDataAccessResourceException("disk I/O error"))
                .when(db).update(org.mockito.ArgumentMatchers.startsWith("UPDATE accounts SET balance = balance +"),
                        org.mockito.ArgumentMatchers.<Object>any(), org.mockito.ArgumentMatchers.<Object>any());
        transfer("{\"source\":\"alice\",\"target\":\"bob\",\"amount\":300}").andExpect(status().isInternalServerError());
        mvc.perform(get("/accounts")).andExpect(jsonPath("$.alice").value(1000));
    }

    @Test
    void successfulTransfer() throws Exception {
        transfer("{\"source\":\"alice\",\"target\":\"bob\",\"amount\":300}").andExpect(jsonPath("$.status").value("done"));
        mvc.perform(get("/accounts")).andExpect(jsonPath("$.alice").value(700)).andExpect(jsonPath("$.bob").value(1300));
    }

    @Test
    void interruptedIntrospectionDeniesToo() throws Exception {
        Thread.currentThread().interrupt();
        report("good-token").andExpect(status().isServiceUnavailable());
        assertThat(Thread.interrupted()).isTrue();
    }

    @Test
    void mainStarts() {
        ReportsApplication.main(new String[] {"--server.port=0", "--spring.main.web-application-type=none"});
    }
}
