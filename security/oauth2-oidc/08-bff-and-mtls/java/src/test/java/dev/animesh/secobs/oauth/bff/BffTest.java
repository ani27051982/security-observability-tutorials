// Lesson 08 (Java) tests: the session cookie's flags on a real Tomcat, a login against a fake provider,
// /api/orders proxied over mTLS (keytool PKI) with the user's token, no token in any response, CSRF.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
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
    static final java.util.concurrent.atomic.AtomicLong DELAY_MS = new java.util.concurrent.atomic.AtomicLong();

    static {
        try {
            OP = new FakeOp();
            PKI = new TestPki();
            ORDERS = PKI.ordersServer(BEARERS, FAILING, DELAY_MS);
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("app.oidc.issuer", () -> OP.issuer);
        r.add("app.oidc.client-secret", () -> "test-secret");
        r.add("app.oidc.timeout", () -> "1s");
        r.add("app.orders-timeout", () -> "1s");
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
        return login(300);
    }

    MockHttpSession login(int expiresIn) throws Exception {
        MockHttpSession session = new MockHttpSession();
        MvcResult start = mvc.perform(get("/oauth2/authorization/keycloak").session(session)).andReturn();
        Map<String, String> q = FakeOp.parse(URI.create(start.getResponse().getRedirectedUrl()).getRawQuery());
        OP.userinfo = Map.of("sub", "alice-id", "preferred_username", "alice");
        OP.tokenResponse = form -> Map.of("access_token", "at-for-alice", "token_type", "Bearer", "expires_in", expiresIn,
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

    /** Each refresh token works once; a second use revokes everything, as Keycloak and lesson 06 do. */
    static Map<String, Object> rotate(Map<String, String> form, AtomicReference<String> valid, AtomicInteger issued) {
        if (!form.getOrDefault("refresh_token", "").equals(valid.get())) {
            valid.set("revoked");
            return Map.of("error", "invalid_grant", "error_description", "Maximum allowed refresh token reuse exceeded");
        }
        int n = issued.incrementAndGet();
        valid.set("rt-" + n);
        return after(300, // long enough for the other requests to arrive with the expired token
                Map.of("access_token", "at-" + n, "token_type", "Bearer", "expires_in", 300, "refresh_token", "rt-" + n));
    }

    /** The status of n requests for the orders, sent together by one browser session; -1 for an exception. */
    List<Integer> inParallel(MockHttpSession session, int n) throws Exception {
        try (ExecutorService tabs = Executors.newFixedThreadPool(n)) {
            Callable<Integer> tab = () -> mvc.perform(get("/api/orders").session(session)).andReturn().getResponse().getStatus();
            return tabs.invokeAll(Collections.nCopies(n, tab)).stream().map(f -> {
                try {
                    return f.get();
                } catch (Exception e) {
                    return -1;
                }
            }).toList();
        }
    }

    static Map<String, Object> after(long millis, Map<String, Object> answer) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return answer;
    }

    @Test
    void aRefusedRefreshEndsTheSessionWithA401() throws Exception {
        MockHttpSession session = login(20);
        OP.tokenResponse = form -> after(300, Map.of("error", "invalid_grant"));
        OP.tokenRequests.clear();
        BEARERS.clear();
        assertThat(inParallel(session, 4)).containsOnly(401);
        assertThat(OP.tokenRequests).hasSize(1);
        assertThat(BEARERS).isEmpty();
        assertThat(session.isInvalid()).isTrue();
        mvc.perform(get("/api/orders").session(login(300))).andExpect(status().isOk()); // signing in again helps
    }

    @Test
    void aRefusedRefreshSaysSignInAgain() throws Exception {
        MockHttpSession session = login(20);
        OP.tokenResponse = form -> Map.of("error", "invalid_grant");
        mvc.perform(get("/api/orders").session(session)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("session expired, sign in again"));
    }

    @Test
    void anUnavailableProviderIsA503ForEveryWaitingRequestAndTheSessionSurvives() throws Exception {
        MockHttpSession session = login(20);
        OP.tokenResponse = form -> after(300, null);
        OP.tokenRequests.clear();
        assertThat(inParallel(session, 4)).containsOnly(503);
        assertThat(OP.tokenRequests).hasSize(1); // one failure for all four, not four in a row
        OP.tokenResponse = form -> Map.of("error", "invalid_client"); // our own secret is wrong: not the user's fault either
        mvc.perform(get("/api/orders").session(session)).andExpect(status().isServiceUnavailable())
                .andExpect(header().string("Retry-After", "5"))
                .andExpect(jsonPath("$.error").value("identity provider unavailable, try again"));
        OP.tokenResponse = form -> Map.of("access_token", "at-later", "token_type", "Bearer", "expires_in", 300);
        mvc.perform(get("/api/orders").session(session)).andExpect(status().isOk());
    }

    @Test
    void aProviderThatNeverAnswersIsGivenUp() throws Exception {
        MockHttpSession session = login(20);
        OP.tokenResponse = form -> after(3_000, Map.of("error", "invalid_grant"));
        long start = System.nanoTime();
        mvc.perform(get("/api/orders").session(session)).andExpect(status().isServiceUnavailable());
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(2_500));
    }

    /** "Aa" and "BB" have the same hash code, so a lock chosen by hash code would make them wait for each other. */
    @Test
    void usersDoNotWaitForEachOther() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        OAuth2AuthorizedClientManager manager = BffConfig.oneAtATimePerUser(request -> {
            if (request.getPrincipal().getName().equals("Aa")) { // this user's refresh hangs at the provider
                entered.countDown();
                BffTest.await(release);
            }
            return null;
        });
        try (ExecutorService tabs = Executors.newFixedThreadPool(2)) {
            tabs.submit(() -> manager.authorize(requestOf("Aa")));
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            Future<?> other = tabs.submit(() -> manager.authorize(requestOf("BB")));
            try {
                assertThat(other).succeedsWithin(Duration.ofSeconds(5));
            } finally {
                release.countDown();
            }
        }
    }

    static OAuth2AuthorizeRequest requestOf(String user) {
        return OAuth2AuthorizeRequest.withClientRegistrationId("keycloak")
                .principal(new TestingAuthenticationToken(user, "n/a")).build();
    }

    static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void parallelRequestsWithAnExpiredTokenShareOneRefresh() throws Exception {
        MockHttpSession session = login(20); // under the 30 s margin: every request finds it due for a refresh
        AtomicReference<String> valid = new AtomicReference<>("rt-1");
        AtomicInteger issued = new AtomicInteger(1);
        OP.tokenResponse = form -> rotate(form, valid, issued);
        OP.tokenRequests.clear();
        BEARERS.clear();
        assertThat(inParallel(session, 4)).containsOnly(200);
        assertThat(OP.tokenRequests).hasSize(1);
        assertThat(BEARERS).hasSize(4).containsOnly("Bearer at-2");
        assertThat(valid.get()).isEqualTo("rt-2"); // not revoked: the session goes on
    }

    @Test
    void aTokenWithMoreThanThirtySecondsLeftIsNotRefreshed() throws Exception {
        MockHttpSession session = login(45);
        OP.tokenRequests.clear();
        mvc.perform(get("/api/orders").session(session)).andExpect(status().isOk());
        assertThat(OP.tokenRequests).isEmpty();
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
        assertThat(BffConfig.httpClient(null, Duration.ofSeconds(1))).isNotNull();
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

    @Test
    void anOrdersServiceThatNeverAnswersIsGivenUpToo() throws Exception {
        MockHttpSession session = login();
        DELAY_MS.set(60_000); // far longer than app.orders-timeout
        long start = System.nanoTime();
        try {
            mvc.perform(get("/api/orders").session(session)).andExpect(status().isBadGateway());
        } finally {
            DELAY_MS.set(0);
        }
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(30));
    }
}
