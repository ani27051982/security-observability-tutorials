// The HTTP surface with MockMvc: JWKS caching header, issue, verify, rotate, purge. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {"lab.admin=true", "lab.jwks-cache-ttl=0", "lab.verifier-cache-ttl=0"})
@AutoConfigureMockMvc
class JwksControllerTest {
    @Test
    void anUnreachableIssuerIsA503NotA401() throws Exception {
        KeyRing ring = new KeyRing("ES256", () -> System.currentTimeMillis() / 1000, 300, 60, 300, true, "i", "a");
        JwksController c = new JwksController(ring, "http://127.0.0.1:9/jwks.json", "", false, -1);
        assertThat(c.me("Bearer " + ring.sign("u")).getStatusCode().value()).isEqualTo(503);
    }

    @Autowired
    MockMvc mvc;

    String token() throws Exception {
        String body = mvc.perform(post("/token").contentType(MediaType.APPLICATION_JSON).content("{\"sub\":\"alice\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.access_token");
    }

    @Test
    void issuesPublishesRotatesAndVerifies() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        mvc.perform(get("/.well-known/jwks.json")).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "max-age=0, public"))
                .andExpect(jsonPath("$.keys.length()").value(2)).andExpect(jsonPath("$.keys[0].d").doesNotExist());
        String old = token();
        mvc.perform(post("/admin/rotate")).andExpect(status().isOk()).andExpect(jsonPath("$.retiring.length()").value(1));
        String fresh = token();
        assertThat(old).isNotEqualTo(fresh);
        for (String t : new String[] {old, fresh}) {
            mvc.perform(get("/me").header("Authorization", "Bearer " + t)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.sub").value("alice"));
        }
        mvc.perform(post("/admin/purge").contentType(MediaType.APPLICATION_JSON).content("{\"force\":true}"))
                .andExpect(jsonPath("$.removed.length()").value(1));
        mvc.perform(get("/me").header("Authorization", "Bearer " + old)).andExpect(status().isUnauthorized());
        mvc.perform(get("/me")).andExpect(status().isUnauthorized());
    }

    @Test
    void httpFetchFailsLoudlyForAnUnreachableIssuer() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> JwksController.httpFetch("http://127.0.0.1:9/jwks").get())
                .hasMessageContaining("cannot fetch JWKS");
    }
}
