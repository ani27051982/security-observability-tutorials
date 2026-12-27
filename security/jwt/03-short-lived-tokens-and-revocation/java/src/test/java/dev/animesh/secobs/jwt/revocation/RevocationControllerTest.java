// The HTTP flow with MockMvc: login, refresh, reuse, logout, logout everywhere. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.JOSEException;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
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

    @Test
    void logoutWithAnExpiredAccessTokenStillEndsTheRefreshFamily() throws Exception {
        String login = postJson("/login", "{\"sub\":\"alice\"}");
        String body = "{\"refresh_token\":\"" + JsonPath.read(login, "$.refresh_token") + "\"}";
        mvc.perform(post("/logout").header("Authorization", "Bearer expired").contentType(MediaType.APPLICATION_JSON)
                .content(body)).andExpect(status().isUnauthorized());
        mvc.perform(post("/refresh").contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isUnauthorized());
    }

    @Test
    void aRefreshDuringALogoutEverywhereGetsNoToken() throws Exception {
        LongSupplier clock = () -> 1_700_000_000L;
        RefreshTokens refresh = new RefreshTokens(clock, 3600);
        Callable<?>[] meanwhile = {null, null}; // before an access token is made, and after the version moved
        TokenService service = new TokenService(new Stores.DenyList(clock, 30), new Stores.Versions(), clock, 300, 30, true, true) {
            @Override
            public String issue(String sub) throws JOSEException {
                run(0);
                return super.issue(sub);
            }

            @Override
            public int revokeAll(String sub) {
                int version = super.revokeAll(sub);
                run(1);
                return version;
            }

            private void run(int i) {
                Callable<?> now = meanwhile[i];
                meanwhile[i] = null;
                try {
                    if (now != null) {
                        now.call();
                    }
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            }
        };
        RevocationController c = new RevocationController(service, refresh);
        String alice = "Bearer " + service.issue("alice");
        Map<String, String> thief = Map.of("refresh_token", refresh.issue("alice"));
        meanwhile[0] = () -> c.logoutAll(alice);
        assertThatThrownBy(() -> c.refresh(thief)).isInstanceOf(RefreshTokens.InvalidRefresh.class);

        String again = "Bearer " + service.issue("alice");
        Map<String, String> thiefAgain = Map.of("refresh_token", refresh.issue("alice"));
        AtomicReference<Throwable> answer = new AtomicReference<>();
        meanwhile[1] = () -> {
            answer.set(catchThrowable(() -> c.refresh(thiefAgain)));
            return null;
        };
        c.logoutAll(again);
        assertThat(answer.get()).isInstanceOf(RefreshTokens.InvalidRefresh.class);
    }
}
