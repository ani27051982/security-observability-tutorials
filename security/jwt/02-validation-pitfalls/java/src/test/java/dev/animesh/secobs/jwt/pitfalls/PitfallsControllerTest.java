// The attacks over HTTP with MockMvc: naive endpoints answer 200 as admin, strict answers 401.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.pitfalls;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class PitfallsControllerTest {
    @Autowired
    MockMvc mvc;

    String body(String path) throws Exception {
        return mvc.perform(get(path)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
    }

    @Test
    void attacksOverHttp() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        String pem = body("/.well-known/public.pem");
        byte[] robots = body("/static/robots.txt").getBytes(StandardCharsets.US_ASCII);
        String legit = JsonPath.read(mvc.perform(post("/token").contentType(MediaType.APPLICATION_JSON).content("{\"sub\":\"alice\"}"))
                .andReturn().getResponse().getContentAsString(), "$.access_token");
        mvc.perform(get("/strict/me").header("Authorization", "Bearer " + legit)).andExpect(jsonPath("$.role").value("user"));
        String[][] cases = {{"/naive/me", Attacks.algNone()}, {"/naive/me", Attacks.algConfusion(pem)},
            {"/naive-files/me", Attacks.kidTraversal(robots)}, {"/naive/me", Attacks.kidSql()}};
        for (String[] c : cases) {
            mvc.perform(get(c[0]).header("Authorization", "Bearer " + c[1])).andExpect(status().isOk())
                    .andExpect(jsonPath("$.role").value("admin"));
            mvc.perform(get("/strict/me").header("Authorization", "Bearer " + c[1])).andExpect(status().isUnauthorized());
        }
        mvc.perform(get("/naive-files/me").header("Authorization", "Bearer x")).andExpect(status().isUnauthorized());
    }
}
