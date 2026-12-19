// Lesson 08 (Java) tests: the session cookie's flags on a real Tomcat, a login against a fake provider,
// /api/orders proxied over mTLS (keytool PKI) with the user's token, no token in any response, CSRF.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class BffTest {
    static final FakeOp OP;
    static final TestPki PKI;
    static final HttpsServer ORDERS;
    static final List<String> BEARERS = TestPki.newLog();
    static final java.util.concurrent.atomic.AtomicBoolean FAILING = new java.util.concurrent.atomic.AtomicBoolean();

    static {
        try {
            OP = new FakeOp();
            PKI = new TestPki();
            ORDERS = PKI.ordersServer(BEARERS, FAILING);
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("app.oidc.issuer", () -> OP.issuer);
        r.add("app.oidc.client-secret", () -> "test-secret");
        r.add("app.orders-url", () -> "https://127.0.0.1:" + ORDERS.getAddress().getPort());
        String p = "spring.ssl.bundle.jks.bff.";
        r.add(p + "keystore.location", () -> "file:" + PKI.dir.resolve("bff.p12"));
        r.add(p + "keystore.password", () -> PKI.password);
        r.add(p + "keystore.type", () -> "PKCS12");
        r.add(p + "truststore.location", () -> "file:" + PKI.dir.resolve("trust.p12"));
        r.add(p + "truststore.password", () -> PKI.password);
        r.add(p + "truststore.type", () -> "PKCS12");
    }

    @AfterAll
    static void stop() {
        OP.close();
        ORDERS.stop(0);
    }

    @Autowired
    MockMvc mvc;

    @LocalServerPort
    int port;

    @Test
    void theSessionCookieIsSecureHttpOnlyAndLax() throws Exception {
        HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + port + "/oauth2/authorization/keycloak")).build(),
                HttpResponse.BodyHandlers.ofString());
        String cookie = r.headers().allValues("set-cookie").stream().filter(c -> c.startsWith("BFFSESSION=")).findFirst()
                .orElseThrow();
        assertThat(cookie).contains("Path=/", "Secure", "HttpOnly", "SameSite=Lax");
        assertThat(r.headers().firstValue("location").orElseThrow()).contains("code_challenge_method=S256");
    }

    MockHttpSession login() throws Exception {
        MockHttpSession session = new MockHttpSession();
        MvcResult start = mvc.perform(get("/oauth2/authorization/keycloak").session(session)).andReturn();
        Map<String, String> q = FakeOp.parse(URI.create(start.getResponse().getRedirectedUrl()).getRawQuery());
        OP.userinfo = Map.of("sub", "alice-id", "preferred_username", "alice");
        OP.tokenResponse = form -> Map.of("access_token", "at-for-alice", "token_type", "Bearer", "expires_in", 300,
                "refresh_token", "rt-1", "scope", "openid orders.read",
                "id_token", OP.idToken("orders-bff", "alice-id", Map.of("nonce", q.get("nonce"), "preferred_username", "alice")));
        mvc.perform(get("/login/oauth2/code/keycloak").param("code", "c").param("state", q.get("state")).session(session))
                .andExpect(status().is3xxRedirection());
        return session;
    }

    @Test
    void ordersAreProxiedOverMtlsWithTheUsersTokenAndNoTokenReachesTheBrowser() throws Exception {
        MockHttpSession session = login();
        String me = mvc.perform(get("/me").session(session)).andExpect(jsonPath("$.username").value("alice"))
                .andReturn().getResponse().getContentAsString();
        String orders = mvc.perform(get("/api/orders").session(session)).andExpect(status().isOk())
                .andExpect(jsonPath("$.caller").value("spiffe://secobs.test/bff")).andReturn().getResponse().getContentAsString();
        assertThat(BEARERS).contains("Bearer at-for-alice");
        assertThat(me + orders).doesNotContain("at-for-alice", "rt-1", "eyJ");
    }

    @Test
    void stateChangingRequestsNeedTheCsrfToken() throws Exception {
        MockHttpSession session = login();
        mvc.perform(post("/logout").session(session)).andExpect(status().isForbidden());
        MvcResult out = mvc.perform(post("/logout").with(csrf()).session(session)).andExpect(status().is3xxRedirection())
                .andReturn();
        assertThat(out.getResponse().getRedirectedUrl()).contains("/protocol/openid-connect/logout", "id_token_hint=");
    }

    @Test
    void withoutABundleThereIsNoClientCertificateAndAnonymousCallsGoToLogin() throws Exception {
        assertThat(BffConfig.httpClient(null)).isNotNull();
        mvc.perform(get("/api/orders")).andExpect(status().is3xxRedirection());
        mvc.perform(get("/healthz")).andExpect(status().isOk());
    }

    @Test
    void aFailingOrdersServiceIs502() throws Exception {
        MockHttpSession session = login();
        FAILING.set(true);
        try {
            mvc.perform(get("/api/orders").session(session)).andExpect(status().isBadGateway());
        } finally {
            FAILING.set(false);
        }
    }
}
