// Defence tests: signed JSON cookies, a JEP 290 allowlist, verified webhooks and signed updates.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.FutureTask;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest(properties = "a08.webhook-secret=whsec-test-only-not-a-secret")
@AutoConfigureMockMvc
class IntegrityDefenceTest {
    static final byte[] SECRET = "whsec-test-only-not-a-secret".getBytes(StandardCharsets.UTF_8);
    static final long NOW = 1_767_225_600L;

    static final class MutableClock extends Clock {
        Instant now = Instant.ofEpochSecond(NOW);

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    @TestConfiguration
    static class Clocks {
        @Bean @Primary MutableClock testClock() { return new MutableClock(); }
    }

    @Autowired MockMvc mvc;
    @Autowired MutableClock clock;
    @Autowired IntegrityController controller;
    @TempDir Path tmp;

    @BeforeEach
    void reset() {
        clock.now = Instant.ofEpochSecond(NOW);
        controller.orders.put(1, "unpaid");
        controller.orders.put(2, "unpaid");
    }

    static byte[] javaSerialized(Object o) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var out = new ObjectOutputStream(bytes)) {
            out.writeObject(o);
        }
        return bytes.toByteArray();
    }

    // --- 1. deserialization ------------------------------------------------------------------
    @Test
    void javaSerializedCookieIsRejectedBeforeParsing() throws Exception {
        Path marker = tmp.resolve("pwned");
        String cookie = Base64.getEncoder().encodeToString(javaSerialized(new ReportExportJob(marker.toString(), "pwned")));
        mvc.perform(get("/prefs").cookie(new Cookie("prefs", cookie))).andExpect(status().isBadRequest());
        assertThat(marker).doesNotExist();
    }

    @Test
    void signedPreferencesRoundTripAndTamperingFails() throws Exception {
        var saved = mvc.perform(post("/prefs").contentType(MediaType.APPLICATION_JSON).content("{\"theme\":\"dark\"}")).andReturn().getResponse();
        assertThat(saved.getHeader("Set-Cookie")).contains("HttpOnly").contains("SameSite=Lax");
        String cookie = saved.getCookie("prefs").getValue();
        mvc.perform(get("/prefs").cookie(new Cookie("prefs", cookie))).andExpect(jsonPath("$.theme").value("dark"));
        String forged = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"role\":\"admin\"}".getBytes()) + "." + cookie.split("\\.")[1];
        mvc.perform(get("/prefs").cookie(new Cookie("prefs", forged)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.detail").value("preferences rejected: bad signature"));
        mvc.perform(get("/prefs")).andExpect(status().isOk());
        mvc.perform(post("/prefs").contentType(MediaType.APPLICATION_JSON).content("[1]")).andExpect(status().is(422));
    }

    @Test
    void signedCookieEdgeCases() {
        SignedCookies c = new SignedCookies("k".repeat(32).getBytes());
        assertThatThrownBy(() -> c.verify("x".repeat(5000))).hasMessage("malformed");
        assertThatThrownBy(() -> c.verify("a.b.c")).hasMessage("malformed");
        assertThatThrownBy(() -> c.verify(c.sign(List.of(1)))).hasMessage("not an object");
        assertThatThrownBy(() -> c.verify(c.signRaw("{".getBytes()))).hasMessage("not JSON");
        assertThat(c.verify(c.sign(java.util.Map.of("a", "b")))).containsEntry("a", "b");
    }

    @Test
    void jep290AllowlistStopsTheGadgetBeforeItsReadObjectRuns() throws Exception {
        Path marker = tmp.resolve("pwned");
        byte[] gadget = javaSerialized(new ReportExportJob(marker.toString(), "pwned"));
        assertThatThrownBy(() -> SafeObjectInput.read(gadget, String.class, "java.lang.String"))
                .isInstanceOf(InvalidClassException.class).hasMessageContaining("REJECTED");
        assertThat(marker).doesNotExist();
        assertThat(SafeObjectInput.read(javaSerialized("hello"), String.class, "java.lang.String")).isEqualTo("hello");
    }

    // --- 2. webhooks ----------------------------------------------------------------------------
    static byte[] event(String id, int order) {
        return ("{\"id\":\"" + id + "\",\"order_id\":" + order + ",\"status\":\"paid\"}").getBytes(StandardCharsets.UTF_8);
    }

    private ResultActions hook(byte[] body, String signature) throws Exception {
        var req = post("/webhooks/payment").contentType(MediaType.APPLICATION_JSON).content(body);
        return mvc.perform(signature == null ? req : req.header("X-Signature", signature));
    }

    @Test
    void webhookNeedsAValidSignature() throws Exception {
        hook(event("evt_1", 1), null).andExpect(status().isUnauthorized());
        hook(event("evt_1", 1), "t=abc,v1=00").andExpect(jsonPath("$.detail").value("missing or malformed signature"));
        hook(event("evt_1", 1), "garbage").andExpect(status().isUnauthorized());
        hook(event("evt_1", 1), IntegrityController.signature("guess".getBytes(), NOW, event("evt_1", 1)))
                .andExpect(jsonPath("$.detail").value("bad signature"));
        hook(event("evt_1", 1), "t=" + NOW).andExpect(jsonPath("$.detail").value("bad signature"));
        mvc.perform(get("/orders/1")).andExpect(jsonPath("$.status").value("unpaid"));
        hook(event("evt_1", 1), IntegrityController.signature(SECRET, NOW, event("evt_1", 1))).andExpect(jsonPath("$.duplicate").value(false));
        mvc.perform(get("/orders/1")).andExpect(jsonPath("$.status").value("paid"));
    }

    @Test
    void signatureCoversTheExactBytes() throws Exception {
        String sig = IntegrityController.signature(SECRET, NOW, event("evt_2", 1));
        hook(event("evt_2", 2), sig).andExpect(status().isUnauthorized());
        hook("{ \"id\": \"evt_2\", \"order_id\": 1, \"status\": \"paid\" }".getBytes(), sig).andExpect(status().isUnauthorized());
    }

    @Test
    void replaysAreIgnoredAndOldTimestampsRefused() throws Exception {
        String sig = IntegrityController.signature(SECRET, NOW, event("evt_3", 1));
        hook(event("evt_3", 1), sig).andExpect(jsonPath("$.duplicate").value(false));
        controller.orders.put(1, "refunded");
        hook(event("evt_3", 1), sig).andExpect(jsonPath("$.duplicate").value(true));
        mvc.perform(get("/orders/1")).andExpect(jsonPath("$.status").value("refunded"));
        clock.now = clock.now.plusSeconds(301);
        hook(event("evt_3", 1), sig).andExpect(jsonPath("$.detail").value("timestamp outside tolerance"));
    }

    @Test
    void aProvidersRetryDaysLaterIsStillADuplicate() throws Exception {
        hook(event("evt_6", 1), IntegrityController.signature(SECRET, NOW, event("evt_6", 1))).andExpect(jsonPath("$.duplicate").value(false));
        controller.orders.put(1, "refunded");
        for (int days : new int[] {1, 3, 30}) {                     // every delivery attempt is signed with a new timestamp
            clock.now = Instant.ofEpochSecond(NOW + days * 86_400L);
            hook(event("evt_6", 1), IntegrityController.signature(SECRET, NOW + days * 86_400L, event("evt_6", 1)))
                    .andExpect(jsonPath("$.duplicate").value(true));
        }
        mvc.perform(get("/orders/1")).andExpect(jsonPath("$.status").value("refunded"));
        long later = NOW + 32 * 86_400L;                            // nobody sends evt_6 any more: the next event clears it
        clock.now = Instant.ofEpochSecond(later);
        hook(event("evt_4", 2), IntegrityController.signature(SECRET, later, event("evt_4", 2))).andExpect(status().isOk());
        assertThat(controller.seen).containsOnlyKeys("evt_4");
    }

    @Test
    void oneEventDeliveredFourTimesAtOnceIsAppliedOnce() throws Exception {
        byte[] body = event("evt_7", 1);
        String sig = IntegrityController.signature(SECRET, NOW, body);
        List<FutureTask<Object>> deliveries = new ArrayList<>();
        List<Thread> threads = new ArrayList<>();
        synchronized (controller.seen) {                            // hold the list until all four stand in front of it
            for (int i = 0; i < 4; i++) {
                deliveries.add(new FutureTask<>(() -> controller.webhook(body, sig).get("duplicate")));
                threads.add(Thread.ofPlatform().start(deliveries.get(i)));
            }
            long limit = System.nanoTime() + 30_000_000_000L;
            while (!threads.stream().allMatch(this::waitsForTheList) && System.nanoTime() < limit) Thread.sleep(5);
            assertThat(threads).allMatch(this::waitsForTheList);    // nobody looks at the list without the lock
        }
        List<Object> duplicates = new ArrayList<>();
        for (FutureTask<Object> d : deliveries) duplicates.add(d.get());
        assertThat(duplicates).containsExactlyInAnyOrder(false, true, true, true);
    }

    private boolean waitsForTheList(Thread t) {
        ThreadInfo info = ManagementFactory.getThreadMXBean().getThreadInfo(t.threadId());
        return info != null && info.getThreadState() == Thread.State.BLOCKED
                && info.getLockInfo().getIdentityHashCode() == System.identityHashCode(controller.seen);
    }

    @Test
    void preferencesThatDoNotFitTheCookieAreRefusedWhenSaved() throws Exception {
        mvc.perform(post("/prefs").contentType(MediaType.APPLICATION_JSON).content("{\"note\":\"" + "x".repeat(5000) + "\"}"))
                .andExpect(status().is(422));
    }

    @Test
    void signedButIncompleteOrUnknownEvents() throws Exception {
        for (String body : new String[] {"{\"id\":\"evt_9\"}", "[1]", "not json"}) {
            hook(body.getBytes(), IntegrityController.signature(SECRET, NOW, body.getBytes())).andExpect(status().is(422));
        }
        hook(event("evt_5", 7), IntegrityController.signature(SECRET, NOW, event("evt_5", 7))).andExpect(status().isNotFound());
        mvc.perform(get("/orders/7")).andExpect(status().isNotFound());
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void missingSecretFailsAtStartup() {
        assertThatThrownBy(() -> new IntegrityController(new SignedCookies(), Clock.systemUTC(), " "))
                .hasMessageContaining("A08_WEBHOOK_SECRET");
    }

    // --- 3. updates -------------------------------------------------------------------------------
    @Test
    void signedUpdatesInstallAndTamperedOnesDoNot() throws Exception {
        KeyPair release = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair attacker = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Updater updater = new Updater(release.getPublic());
        byte[] good = "plugin v2".getBytes(), evil = "evil plugin".getBytes();
        var m = Updater.sign(release.getPrivate(), "reports", 2, Updater.sha256(good));
        assertThat(Files.readAllBytes(updater.apply(m, good, tmp, 1))).isEqualTo(good);

        assertThatThrownBy(() -> updater.apply(m, evil, tmp, 1)).hasMessage("artifact does not match the signed manifest");
        var swapped = new Updater.Manifest("reports", 2, Updater.sha256(evil), m.signature());
        assertThatThrownBy(() -> updater.apply(swapped, evil, tmp, 1)).hasMessage("manifest signature invalid");
        var forged = Updater.sign(attacker.getPrivate(), "reports", 3, Updater.sha256(evil));
        assertThatThrownBy(() -> updater.apply(forged, evil, tmp, 1)).hasMessage("manifest signature invalid");
        var garbage = new Updater.Manifest("reports", 3, Updater.sha256(evil), "zz");
        assertThatThrownBy(() -> updater.apply(garbage, evil, tmp, 1)).hasMessage("manifest signature invalid");
        var rollback = Updater.sign(release.getPrivate(), "reports", 1, Updater.sha256(good));
        assertThatThrownBy(() -> updater.apply(rollback, good, tmp, 1)).hasMessage("version 1 is not newer than 1");
        var traversal = Updater.sign(release.getPrivate(), "../../etc/x", 3, Updater.sha256(good));
        assertThatThrownBy(() -> updater.apply(traversal, good, tmp, 1)).hasMessage("bad plugin name");
        try (var files = Files.list(tmp)) {
            assertThat(files.count()).isEqualTo(1);                       // only the legitimate install
        }
    }

    @Test
    void mainStartsAndStops() {
        var ctx = org.springframework.boot.SpringApplication.run(IntegrityApplication.class, "--server.port=0",
                "--a08.webhook-secret=dev-only-not-a-secret");
        assertThat(ctx.isRunning()).isTrue();
        ctx.close();
    }
}
