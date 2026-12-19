// HTTP with MockMvc: logout and ban kill the session at once; the JWT keeps working. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.sessions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
class SessionsControllerTest {
    @Autowired
    MockMvc mvc;

    @Test
    void logoutAndBan() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        MvcResult login = mvc.perform(post("/session/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"sub\":\"alice\",\"permissions\":5}")).andReturn();
        String setCookie = login.getResponse().getHeader("Set-Cookie");
        assertThat(setCookie).contains("HttpOnly").contains("Secure").contains("SameSite=Lax");
        Cookie sid = new Cookie("sid", setCookie.substring(4, setCookie.indexOf(';')));
        mvc.perform(get("/session/me").cookie(sid)).andExpect(jsonPath("$.permissions").value(5));
        String token = JsonPath.read(mvc.perform(post("/jwt/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"sub\":\"alice\",\"permissions\":5}")).andReturn().getResponse().getContentAsString(), "$.access_token");
        mvc.perform(post("/jwt/logout")).andExpect(jsonPath("$.revoked").value(false));
        mvc.perform(post("/admin/ban/alice")).andExpect(jsonPath("$.sessions_revoked").value(1));
        mvc.perform(get("/session/me").cookie(sid)).andExpect(status().isUnauthorized());
        mvc.perform(get("/jwt/me").header("Authorization", "Bearer " + token)).andExpect(jsonPath("$.banned_but_valid").value(true));
        mvc.perform(get("/jwt/me").header("Authorization", "Bearer nope")).andExpect(status().isUnauthorized());
        mvc.perform(post("/session/logout").cookie(sid)).andExpect(jsonPath("$.revoked").value(false));
    }
}
