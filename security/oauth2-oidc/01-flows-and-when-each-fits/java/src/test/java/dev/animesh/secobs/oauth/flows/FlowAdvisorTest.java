// Lesson 01 (Java) tests: the decision table, the device poller on a fake clock, and the HTTP API.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.flows;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.client.RestClient;

@SpringBootTest
@AutoConfigureMockMvc
class FlowAdvisorTest {

    @Autowired
    MockMvc mvc;

    static FlowAdvisor.Advice advise(boolean user, boolean secret, boolean browser, String requested) {
        return FlowAdvisor.advise(new FlowAdvisor.ClientProfile("c", user, secret, browser, requested));
    }

    @Test
    void eachClientGetsTheGrantThatFits() {
        assertThat(advise(true, true, true, null).flow()).isEqualTo(FlowAdvisor.AUTH_CODE_PKCE);
        assertThat(advise(true, false, true, null).clientType()).isEqualTo("public");
        assertThat(advise(false, true, true, null).flow()).isEqualTo(FlowAdvisor.CLIENT_CREDENTIALS);
        assertThat(advise(true, false, false, null).flow()).isEqualTo(FlowAdvisor.DEVICE_CODE);
        assertThat(advise(false, false, true, null).instead()).contains("workload identity");
    }

    @Test
    void implicitAndPasswordAreRefused() {
        assertThat(advise(true, false, true, "implicit").flow()).isEqualTo(FlowAdvisor.REFUSED);
        assertThat(advise(true, true, true, "password").instead()).isEqualTo(FlowAdvisor.AUTH_CODE_PKCE);
    }

    /** Answers polls from a script; time only moves when the poller sleeps. */
    static final class Script implements DevicePoller.TokenEndpoint, DevicePoller.Sleeper {
        final Deque<String> errors;
        final List<Long> waits = new ArrayList<>();
        long now;

        Script(String... errors) {
            this.errors = new ArrayDeque<>(List.of(errors));
        }

        @Override
        public DevicePoller.Response post(Map<String, String> form) {
            assertThat(form).containsEntry("grant_type", DevicePoller.DEVICE_GRANT);
            String e = errors.pop();
            return e.isEmpty() ? new DevicePoller.Response(200, Map.of("access_token", "at"))
                    : new DevicePoller.Response(400, Map.of("error", e));
        }

        @Override
        public void sleep(long seconds) {
            waits.add(seconds);
            now += seconds;
        }

        DevicePoller poller() {
            return new DevicePoller(this, this, () -> now);
        }
    }

    @Test
    void slowDownAddsFiveSecondsToEveryLaterPoll() throws InterruptedException {
        Script s = new Script("authorization_pending", "slow_down", "authorization_pending", "slow_down", "");
        DevicePoller.Result r = s.poller().poll("tv", "dc", 5, 600);
        assertThat(r.tokens()).containsEntry("access_token", "at");
        assertThat(s.waits).containsExactly(5L, 5L, 10L, 10L, 15L);
        assertThat(r.polls()).hasSize(5);
    }

    @Test
    void deniedAndExpiredEndTheFlow() {
        Script denied = new Script("authorization_pending", "access_denied");
        assertThatThrownBy(() -> denied.poller().poll("tv", "dc", 5, 600)).hasMessage("access_denied");
        Script slow = new Script("authorization_pending", "authorization_pending", "authorization_pending");
        assertThatThrownBy(() -> slow.poller().poll("tv", "dc", 5, 12))
                .isInstanceOfSatisfying(DevicePoller.DeviceFlowException.class, e -> assertThat(e.polls()).hasSize(2))
                .hasMessage("expired_token");
    }

    @Test
    void httpTokenEndpointKeepsErrorBodies() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/token", ex -> {
            String form = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            boolean ok = form.contains("device_code=good");
            byte[] body = (ok ? "{\"access_token\":\"at\"}" : "{\"error\":\"authorization_pending\"}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(ok ? 200 : 400, body.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/token";
            HttpTokenEndpoint endpoint = new HttpTokenEndpoint(RestClient.create(), url);
            assertThat(endpoint.post(Map.of("device_code", "bad")))
                    .isEqualTo(new DevicePoller.Response(400, Map.of("error", "authorization_pending")));
            assertThat(endpoint.post(Map.of("device_code", "good")).status()).isEqualTo(200);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void apiServesTheTableAndAdvice() throws Exception {
        mvc.perform(get("/flows")).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(6));
        mvc.perform(post("/advise").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"tv\",\"userPresent\":true,\"canKeepSecret\":false,\"hasBrowser\":false}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.flow").value(FlowAdvisor.DEVICE_CODE));
    }

    @Test
    void mainStarts() {
        FlowsApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
