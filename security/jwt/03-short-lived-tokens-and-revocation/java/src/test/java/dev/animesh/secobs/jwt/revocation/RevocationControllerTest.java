// The HTTP flow with MockMvc: login, refresh, reuse, logout, logout everywhere. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class RevocationControllerTest {
    @Autowired
    MockMvc mvc;

    String postJson(String path, String json) throws Exception {
        return mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(path)
                .contentType(MediaType.APPLICATION_JSON).content(json)).andExpect(status().isOk()).andReturn().getResponse()
                .getContentAsString();
    }

    @Test
    void fullFlow() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        String login = postJson("/login", "{\"sub\":\"alice\"}");
        String access = JsonPath.read(login, "$.access_token");
        String rt = JsonPath.read(login, "$.refresh_token");
        mvc.perform(get("/me").header("Authorization", "Bearer " + access)).andExpect(jsonPath("$.sub").value("alice"));
        String refreshed = postJson("/refresh", "{\"refresh_token\":\"" + rt + "\"}");
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/refresh")
                .contentType(MediaType.APPLICATION_JSON).content("{\"refresh_token\":\"" + rt + "\"}")).andExpect(status().isUnauthorized());
        mvc.perform(post("/logout").header("Authorization", "Bearer " + access)).andExpect(status().isOk());
        mvc.perform(get("/me").header("Authorization", "Bearer " + access)).andExpect(status().isUnauthorized());
        String other = JsonPath.read(refreshed, "$.access_token");
        mvc.perform(post("/logout-all").header("Authorization", "Bearer " + other)).andExpect(jsonPath("$.version").value(1));
        mvc.perform(get("/me").header("Authorization", "Bearer " + other)).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutEndsTheRefreshFamilyToo() throws Exception {
        String login = postJson("/login", "{\"sub\":\"alice\"}");
        String body = "{\"refresh_token\":\"" + JsonPath.read(login, "$.refresh_token") + "\"}";
        mvc.perform(post("/logout").header("Authorization", "Bearer " + JsonPath.read(login, "$.access_token"))
                .contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(jsonPath("$.refresh_revoked").value(true));
        mvc.perform(post("/refresh").contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isUnauthorized());
    }
}
