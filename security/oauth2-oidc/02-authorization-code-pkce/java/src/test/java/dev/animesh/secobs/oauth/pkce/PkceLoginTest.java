// Lesson 02 (Java) tests: PKCE by hand (RFC 7636 vector) and a full Spring oauth2Login against a fake
// provider: the challenge on the way out, the verifier on the way back, state and nonce enforced.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.pkce;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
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
class PkceLoginTest {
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
        OP.userinfo = Map.of("sub", "alice-id", "preferred_username", "alice");
    }

    @Test
    void rfc7636AppendixBVector() {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assertThat(Pkce.s256(verifier)).isEqualTo("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assertThat(Pkce.verify(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256")).isTrue();
        assertThat(Pkce.verify(verifier, verifier, "plain")).isFalse();
        assertThat(Pkce.verify("short", Pkce.s256("short"), "S256")).isFalse();
        assertThat(Pkce.verify(null, "x", "S256")).isFalse();
        assertThat(Pkce.verify(Pkce.newVerifier(), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256")).isFalse();
        assertThat(Pkce.newVerifier()).hasSize(43).isNotEqualTo(Pkce.newVerifier());
    }

    /** Starts a login and returns the authorization request's query parameters. */
    Map<String, String> startLogin(MockHttpSession session) throws Exception {
        MvcResult r = mvc.perform(get("/oauth2/authorization/keycloak").session(session))
                .andExpect(status().is3xxRedirection()).andReturn();
        URI location = URI.create(r.getResponse().getRedirectedUrl());
        assertThat(location.getPath()).isEqualTo("/realms/test/protocol/openid-connect/auth");
        return FakeOp.parse(location.getRawQuery());
    }

    @Test
    void theAuthorizationRequestCarriesAnS256ChallengeStateAndNonce() throws Exception {
        Map<String, String> q = startLogin(new MockHttpSession());
        assertThat(q).containsEntry("code_challenge_method", "S256").containsEntry("client_id", "flows-web")
                .containsEntry("response_type", "code").containsKeys("state", "nonce");
        assertThat(q.get("code_challenge")).hasSize(43);
        assertThat(q.get("scope")).isEqualTo("openid profile");
    }

    @Test
    void theCallbackSendsTheVerifierAndSignsTheUserIn() throws Exception {
        MockHttpSession session = new MockHttpSession();
        Map<String, String> q = startLogin(session);
        OP.tokenResponse = form -> tokens(form, q.get("nonce"));
        mvc.perform(get("/login/oauth2/code/keycloak").param("code", "code-1").param("state", q.get("state"))
                .session(session)).andExpect(status().is3xxRedirection()).andExpect(redirectedUrl("/"));
        Map<String, String> sent = OP.tokenRequests.get(0);
        assertThat(sent).containsEntry("code", "code-1").containsEntry("client_id", "flows-web")
                .doesNotContainKey("client_secret");
        assertThat(Pkce.verify(sent.get("code_verifier"), q.get("code_challenge"), "S256")).isTrue();
        mvc.perform(get("/me").session(session)).andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("alice")).andExpect(jsonPath("$.issuer").value(OP.issuer));
    }

    @Test
    void aCallbackWithAnotherStateIsRefused() throws Exception {
        MockHttpSession session = new MockHttpSession();
        startLogin(session);
        mvc.perform(get("/login/oauth2/code/keycloak").param("code", "c").param("state", "attacker-state")
                .session(session)).andExpect(redirectedUrl("/login?error"));
        assertThat(OP.tokenRequests).isEmpty(); // the code was never even redeemed
    }

    @Test
    void anIdTokenWithAnotherNonceIsRefused() throws Exception {
        MockHttpSession session = new MockHttpSession();
        Map<String, String> q = startLogin(session);
        OP.tokenResponse = form -> tokens(form, "nonce-from-another-login");
        mvc.perform(get("/login/oauth2/code/keycloak").param("code", "c").param("state", q.get("state"))
                .session(session)).andExpect(redirectedUrl("/login?error"));
        assertThat(OP.tokenRequests).hasSize(1);
    }

    @Test
    void healthIsPublicAndMeIsNot() throws Exception {
        mvc.perform(get("/healthz")).andExpect(status().isOk());
        mvc.perform(get("/me")).andExpect(status().is3xxRedirection());
    }

    @Test
    void mainStarts() {
        PkceApplication.main(new String[] {"--server.port=0"});
    }

    static Map<String, Object> tokens(Map<String, String> form, String nonce) {
        Map<String, Object> body = new HashMap<>();
        body.put("access_token", "at-1");
        body.put("token_type", "Bearer");
        body.put("expires_in", 300);
        body.put("scope", "openid profile");
        body.put("id_token", OP.idToken("flows-web", "alice-id", Map.of("nonce", nonce, "preferred_username", "alice")));
        return body;
    }
}
