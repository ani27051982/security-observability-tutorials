// Lesson 03 (Java) tests: a full OIDC login against a fake provider, each ID token defect refused,
// userinfo for another subject refused, and RP-initiated logout with id_token_hint.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.oidclogin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
class OidcLoginTest {
    static final FakeOp OP;

    static {
        try {
            OP = new FakeOp();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @DynamicPropertySource
    static void idp(DynamicPropertyRegistry registry) {
        registry.add("app.oidc.issuer", () -> OP.issuer);
        registry.add("app.oidc.client-secret", () -> "test-secret");
    }

    @AfterAll
    static void stop() {
        OP.close();
    }

    @Autowired
    MockMvc mvc;

    @BeforeEach
    void reset() {
        OP.tokenRequests.clear();
        OP.userinfo = Map.of("sub", "alice-id", "preferred_username", "alice", "email", "alice@example.test",
                "name", "Alice Demo");
    }

    /** Logs in with an ID token built from the defaults plus {@code changes}; returns the callback result. */
    MvcResult login(MockHttpSession session, String audience, Map<String, Object> changes) throws Exception {
        MvcResult start = mvc.perform(get("/oauth2/authorization/keycloak").session(session)).andReturn();
        Map<String, String> q = FakeOp.parse(URI.create(start.getResponse().getRedirectedUrl()).getRawQuery());
        assertThat(q.get("scope")).isEqualTo("openid profile email");
        Map<String, Object> claims = new HashMap<>(Map.of("nonce", q.get("nonce"), "preferred_username", "alice"));
        claims.putAll(changes);
        String issuerOverride = (String) claims.remove("iss");
        OP.tokenResponse = form -> {
            String idToken = OP.idToken(audience, "alice-id", claims);
            if (issuerOverride != null) {
                idToken = OP.idTokenWithIssuer(issuerOverride, audience, "alice-id", claims);
            }
            return Map.of("access_token", "at-1", "token_type", "Bearer", "expires_in", 300, "id_token", idToken);
        };
        return mvc.perform(get("/login/oauth2/code/keycloak").param("code", "c").param("state", q.get("state"))
                .session(session)).andReturn();
    }

    @Test
    void aGoodLoginReachesMeWithClaimsOnly() throws Exception {
        MockHttpSession session = new MockHttpSession();
        assertThat(login(session, "oidc-web", Map.of()).getResponse().getRedirectedUrl()).isEqualTo("/");
        assertThat(OP.tokenRequests.get(0)).doesNotContainKey("client_secret"); // client_secret_basic
        mvc.perform(get("/me").session(session)).andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice")).andExpect(jsonPath("$.email").value("alice@example.test"))
                .andExpect(jsonPath("$.issuer").value(OP.issuer));
    }

    @Test
    void anIdTokenForAnotherAudienceIsRefused() throws Exception {
        assertThat(login(new MockHttpSession(), "another-client", Map.of()).getResponse().getRedirectedUrl())
                .isEqualTo("/login?error");
    }

    @Test
    void anIdTokenFromAnotherIssuerIsRefused() throws Exception {
        assertThat(login(new MockHttpSession(), "oidc-web", Map.of("iss", "http://evil.test/realms/test"))
                .getResponse().getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    void anIdTokenWithAnotherAuthorizedPartyIsRefused() throws Exception {
        assertThat(login(new MockHttpSession(), "oidc-web", Map.of("azp", "another-client"))
                .getResponse().getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    void theNonceOfAnotherLoginIsRefused() throws Exception {
        assertThat(login(new MockHttpSession(), "oidc-web", Map.of("nonce", "nonce-of-another-login"))
                .getResponse().getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    void springDoesNotCompareAtHashWithTheAccessToken() throws Exception {
        // OpenID Connect Core 3.1.3.8 leaves the check to the client in the code flow; the Python version does it
        assertThat(login(new MockHttpSession(), "oidc-web", Map.of("at_hash", "AAAAAAAAAAAAAAAAAAAAAA"))
                .getResponse().getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void userinfoForAnotherSubjectIsRefused() throws Exception {
        OP.userinfo = Map.of("sub", "mallory-id", "preferred_username", "mallory");
        assertThat(login(new MockHttpSession(), "oidc-web", Map.of()).getResponse().getRedirectedUrl())
                .isEqualTo("/login?error");
    }

    @Test
    void logoutRedirectsToTheProviderWithIdTokenHint() throws Exception {
        MockHttpSession session = new MockHttpSession();
        login(session, "oidc-web", Map.of());
        MvcResult r = mvc.perform(post("/logout").with(csrf()).session(session)).andReturn();
        URI to = URI.create(r.getResponse().getRedirectedUrl());
        Map<String, String> q = FakeOp.parse(to.getRawQuery());
        assertThat(to.getPath()).isEqualTo("/realms/test/protocol/openid-connect/logout");
        assertThat(q.get("id_token_hint")).contains(".");
        assertThat(q.get("post_logout_redirect_uri")).isEqualTo("http://localhost/logged-out");
        mvc.perform(get("/me").session(session)).andExpect(status().is3xxRedirection());
    }

    @Test
    void publicPagesAndAnonymousAccess() throws Exception {
        mvc.perform(get("/healthz")).andExpect(status().isOk());
        mvc.perform(get("/logged-out")).andExpect(jsonPath("$.status").value("logged out"));
        mvc.perform(get("/me")).andExpect(redirectedUrl("/oauth2/authorization/keycloak"));
    }

    @Test
    void mainStarts() {
        OidcLoginApplication.main(new String[] {"--server.port=0"});
    }
}
