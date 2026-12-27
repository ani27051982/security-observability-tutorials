// Defence tests: every A06 attack that works on the vulnerable shop is refused by the fixed one.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "shop.payout-delay-ms=50")
@AutoConfigureMockMvc
class ShopDefenceTest {
    /** A clock the test can move forward a day. */
    static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-03-01T12:00:00Z");

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        Runnable onRead = () -> {};

        @Override public Instant instant() {
            Runnable once = onRead;
            onRead = () -> {};
            once.run();
            return now;
        }
    }

    @TestConfiguration
    static class Clocks {
        @Bean @Primary MutableClock testClock() { return new MutableClock(); }
    }

    @Autowired MockMvc mvc;
    @Autowired Shop shop;
    @Autowired JdbcTemplate jdbc;
    @Autowired MutableClock clock;
    @LocalServerPort int port;

    @BeforeEach
    void reset() {
        jdbc.execute("DELETE FROM redemptions; DELETE FROM orders; DELETE FROM payouts; "
                + "UPDATE wallets SET balance = 10000, limit_day = '', withdrawn = 0");
        clock.now = Instant.parse("2026-03-01T12:00:00Z");
    }

    private ResultActions order(String json) throws Exception {
        return mvc.perform(post("/orders").contentType(MediaType.APPLICATION_JSON).content(json));
    }

    private ResultActions withdraw(String user, long amount) throws Exception {
        return mvc.perform(post("/wallet/withdraw").contentType(MediaType.APPLICATION_JSON)
                .content("{\"user\":\"" + user + "\",\"amount\":" + amount + "}"));
    }

    private long id(ResultActions r) throws Exception {
        return Long.parseLong(r.andReturn().getResponse().getContentAsString().replaceAll(".*\"id\":(\\d+).*", "$1"));
    }

    @ParameterizedTest
    @ValueSource(ints = {-5, 0, 11, 1_000_000})
    void quantityOutsideOneToTenIsRejected(int quantity) throws Exception {
        order("{\"user\":\"alice\",\"sku\":\"book\",\"quantity\":" + quantity + "}").andExpect(status().is(422));
        assertThat(shop.balance("alice")).isEqualTo(10_000);
    }

    @Test
    void negativeWithdrawalIsRejected() throws Exception {
        withdraw("alice", -50_000).andExpect(status().is(422));
        assertThat(shop.balance("alice")).isEqualTo(10_000);
    }

    @Test
    void unknownFieldsAreRejected() throws Exception {
        order("{\"user\":\"alice\",\"sku\":\"book\",\"quantity\":1,\"discountPercent\":100}").andExpect(status().isBadRequest());
    }

    @Test
    void databaseRefusesANegativeBalance() {
        assertThatThrownBy(() -> jdbc.update("UPDATE wallets SET balance = -1 WHERE owner = 'alice'"))
                .hasMessageContaining("CONSTRAINT");
    }

    @Test
    void couponWorksOncePerUser() throws Exception {
        String withCoupon = "{\"user\":\"alice\",\"sku\":\"book\",\"quantity\":1,\"coupon\":\"WELCOME20\"}";
        order(withCoupon).andExpect(status().isCreated()).andExpect(jsonPath("$.total").value(1200));
        order(withCoupon).andExpect(status().isConflict()).andExpect(jsonPath("$.detail").value("coupon already used"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM orders", Long.class)).isEqualTo(1);  // rolled back
        order(withCoupon.replace("alice", "bob")).andExpect(status().isCreated());
    }

    @Test
    void orderIsAStateMachine() throws Exception {
        long id = id(order("{\"user\":\"alice\",\"sku\":\"book\",\"quantity\":1}").andExpect(status().isCreated()));
        mvc.perform(post("/orders/" + id + "/ship")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.detail").value("order is created, expected paid"));
        mvc.perform(post("/orders/" + id + "/pay")).andExpect(jsonPath("$.status").value("paid"));
        mvc.perform(post("/orders/" + id + "/pay")).andExpect(status().isConflict());
        mvc.perform(post("/orders/" + id + "/ship")).andExpect(jsonPath("$.status").value("shipped"));
        assertThat(shop.balance("alice")).isEqualTo(8_500);
    }

    @Test
    void payingWithoutFundsRollsBackTheStateChange() throws Exception {
        long id = id(order("{\"user\":\"alice\",\"sku\":\"book\",\"quantity\":10}"));
        mvc.perform(post("/orders/" + id + "/pay")).andExpect(status().isPaymentRequired());
        mvc.perform(post("/orders/" + id + "/ship")).andExpect(jsonPath("$.detail").value("order is created, expected paid"));
    }

    @Test
    void dailyLimitResetsTheNextDay() throws Exception {
        withdraw("alice", 3_000).andExpect(status().isOk());
        withdraw("alice", 3_000).andExpect(status().isTooManyRequests()).andExpect(jsonPath("$.detail").value("daily limit reached"));
        withdraw("alice", 2_000).andExpect(status().isOk());
        clock.now = clock.now.plus(Duration.ofDays(1));
        withdraw("alice", 3_000).andExpect(status().isOk());
        withdraw("alice", 10_001).andExpect(status().isPaymentRequired());
        withdraw("alice", Long.MAX_VALUE).andExpect(status().isPaymentRequired());
        mvc.perform(get("/wallets/alice")).andExpect(jsonPath("$.balance").value(2_000));
    }

    @Test
    void aWithdrawalThatLosesTheRaceForTheMoneyHearsAboutTheMoney() throws Exception {
        jdbc.update("UPDATE wallets SET balance = 4000 WHERE owner = 'alice'");
        clock.onRead = () -> {                  // runs after the second withdrawal has read the balance (4000)
            try {
                shop.withdraw("alice", 2_500);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        };
        withdraw("alice", 2_500).andExpect(status().isPaymentRequired())
                .andExpect(jsonPath("$.detail").value("insufficient funds"));
        assertThat(shop.balance("alice")).isEqualTo(1_500);
    }

    @Test
    void errorsAndLookups() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        mvc.perform(get("/wallets/mallory")).andExpect(status().isNotFound());
        order("{\"user\":\"alice\",\"sku\":\"laptop\",\"quantity\":1}").andExpect(status().isNotFound());
        order("{\"user\":\"alice\",\"sku\":\"book\",\"quantity\":1,\"coupon\":\"FREE\"}").andExpect(status().isBadRequest());
        mvc.perform(post("/orders/99/ship")).andExpect(status().isNotFound());
    }

    @Test
    void tenConcurrentWithdrawalsOverRealHttpPayOutOnce() throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/wallet/withdraw"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"user\":\"bob\",\"amount\":4000}")).build();
        CountDownLatch gate = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(10)) {
            for (int i = 0; i < 10; i++) {
                results.add(pool.submit(() -> {
                    gate.await();
                    return client.send(req, HttpResponse.BodyHandlers.ofString()).statusCode();
                }));
            }
            gate.countDown();
            List<Integer> codes = new ArrayList<>();
            for (Future<Integer> f : results) codes.add(f.get());
            assertThat(codes).containsOnly(200, 429).filteredOn(c -> c == 200).hasSize(1);
        }
        assertThat(shop.payouts("bob", "paid")).containsExactly(4_000L);
        mvc.perform(get("/payouts/bob")).andExpect(jsonPath("$.payouts.length()").value(1));
        assertThat(shop.balance("bob")).isEqualTo(6_000);
    }

    @Test
    void mainStartsAndStops() {
        var ctx = org.springframework.boot.SpringApplication.run(ShopApplication.class, "--server.port=0");
        assertThat(ctx.getBean(Clock.class)).isNotNull();
        ctx.close();
    }
}
