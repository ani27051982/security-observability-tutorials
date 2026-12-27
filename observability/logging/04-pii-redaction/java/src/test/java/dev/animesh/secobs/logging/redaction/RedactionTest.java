/*
 * No generated secret appears anywhere in the captured output; the useful parts survive; look-alikes stay.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.logging.redaction;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class RedactionTest {

    static final JsonMapper JSON = JsonMapper.builder().build();
    static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    MockMvc mvc;

    static String hex(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes());
    }

    @Test
    void nothingGeneratedLeaksThroughAnyPath(CapturedOutput out) throws Exception {
        String email = "jane.doe." + hex(3) + "@example.com";
        String password = "pw-" + hex(8);
        String jwt = b64("{\"alg\":\"HS256\"}") + "." + b64("{\"sub\":\"u-" + hex(4) + "\"}") + "." + hex(16);
        String apiToken = hex(12);
        String body = JSON.writeValueAsString(Map.of("name", "Jane", "email", email, "password", password,
                "card_number", "4111 1111 1111 1111"));
        mvc.perform(post("/signup").contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isCreated());
        mvc.perform(get("/profile").header("Authorization", "Bearer " + jwt).header("Cookie", "session=" + apiToken))
                .andExpect(status().isOk());
        mvc.perform(get("/search").param("email", email).param("token", apiToken)).andExpect(status().isOk());
        String pay = JSON.writeValueAsString(Map.of("email", email, "card_number", "5555555555554444"));
        mvc.perform(post("/pay").contentType(MediaType.APPLICATION_JSON).content(pay)).andExpect(status().is(402));
        LoggerFactory.getLogger("db").warn("connecting to postgresql://orders:{}@db:5432/orders", apiToken);

        String all = out.getOut();
        for (String secret : List.of(email, password, jwt, apiToken, "4111 1111 1111 1111", "4111111111111111",
                "5555555555554444")) {
            assertThat(all).as(secret).doesNotContain(secret);
        }
        JsonNode signup = line(out, "signup.received");
        assertThat(signup.path("body").path("password").asString()).isEqualTo(Redactor.MASK);
        assertThat(signup.path("body").path("email").asString()).isEqualTo("j***@example.com");
        assertThat(signup.path("body").path("name").asString()).isEqualTo("Jane");
        assertThat(line(out, "payment.failed").path("error").path("stack_trace").asString()).contains("[CARD ****4444]");
        assertThat(line(out, "auth.checked").path("headers").path("Authorization").asString()).isEqualTo(Redactor.MASK);
        assertThat(all).contains("charging card [CARD ****1111] for j***@example.com");
    }

    static JsonNode line(CapturedOutput out, String message) {
        return out.getOut().lines().filter(l -> l.startsWith("{")).map(JSON::readTree)
                .filter(e -> e.path("message").asString().equals(message)).findFirst().orElseThrow();
    }

    @Test
    void patternsAndLookAlikes() {
        assertThat(Redactor.redact("order 1234567890123456 shipped")).isEqualTo("order 1234567890123456 shipped");
        assertThat(Redactor.redact("card 4111-1111-1111-1111")).isEqualTo("card [CARD ****1111]");
        assertThat(Redactor.redact("https://bob:hunter2@example.com/x")).isEqualTo("https://[REDACTED]@example.com/x");
        assertThat(Redactor.redact("/cb?code=abc123&state=xyz")).isEqualTo("/cb?code=[REDACTED]&state=xyz");
        assertThat(Redactor.redact("Basic dXNlcjpwYXNzd29yZA==")).isEqualTo("Basic [REDACTED]");
        assertThat(Redactor.redact((String) null)).isNull();
        assertThat(Redactor.redact("trace_id", "4111111111111111")).isEqualTo("4111111111111111");
        assertThat(Redactor.redact("amount", 4111111111111111L)).isEqualTo("[CARD ****1111]");
        assertThat(Redactor.redact("amount", 1234567890123L)).isEqualTo(1234567890123L);
        assertThat(Redactor.redact("ok", true)).isEqualTo(true);
        assertThat(Redactor.redact("x", null)).isNull();
        assertThat(Redactor.redact("items", List.of("a"))).isEqualTo(List.of("a"));
        assertThat(Redactor.redact("user", new AccountsController.User(1, "a@example.com")))
                .isEqualTo("User[userId=1, email=a***@example.com]");
        assertThat(Redactor.redact("API-Key", "k")).isEqualTo(Redactor.MASK);
        assertThat(Redactor.redact("X-Api-Key", "k-123")).isEqualTo(Redactor.MASK);
        assertThat(Redactor.luhn("79927398713")).isTrue();
        assertThat(Redactor.luhn("79927398710")).isFalse();
    }

    @Test
    void healthAndMain() throws Exception {
        mvc.perform(get("/healthz")).andExpect(status().isOk());
        RedactionApplication.main(new String[] {"--spring.main.web-application-type=none"});
    }
}
