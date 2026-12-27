// What the bank answers decides what happens to the held money: refused gives it back once, a timeout keeps it
// held until the same reference is asked again.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest(properties = "shop.settle-every-ms=3600000")     // the tests call settlePending themselves
@AutoConfigureMockMvc
class PayoutFailureTest {
    /** Pays each reference at most once, like a real bank; {@code answer} is what the shop gets to hear. */
    static final class Bank extends PayoutProvider {
        final List<String> asked = Collections.synchronizedList(new ArrayList<>());
        final Map<String, Long> paid = new ConcurrentHashMap<>();
        volatile String answer;
        volatile CyclicBarrier together;

        Bank() { super(0); }

        @Override public void pay(String ref, String user, long amount) throws InterruptedException {
            asked.add(ref);
            try {
                together.await();                               // callers with the same reference really overlap
            } catch (BrokenBarrierException e) {
                throw new IllegalStateException(e);
            }
            switch (answer) {
                case "refused" -> throw new PayoutRefused("account closed");
                case "lost" -> throw new IllegalStateException("the request never arrived");
                case "killed" -> throw new InterruptedException("the process went away");
                default -> paid.putIfAbsent(ref, amount);
            }
            if (answer.equals("timeout")) throw new IllegalStateException("paid, but the answer never came back");
        }
    }

    @TestConfiguration
    static class Stubs {
        @Bean @Primary Bank bank() { return new Bank(); }
        @Bean @Primary ShopDefenceTest.MutableClock testClock() { return new ShopDefenceTest.MutableClock(); }
    }

    @Autowired MockMvc mvc;
    @Autowired Shop shop;
    @Autowired Bank bank;
    @Autowired JdbcTemplate jdbc;
    @Autowired ShopDefenceTest.MutableClock clock;

    @BeforeEach
    void reset() {
        jdbc.execute("DELETE FROM payouts; UPDATE wallets SET balance = 10000, limit_day = '', withdrawn = 0");
        clock.now = Instant.parse("2026-03-01T12:00:00Z");
        bank.asked.clear();
        bank.paid.clear();
        bank.together = new CyclicBarrier(1);
    }

    private ResultActions withdraw(String answer, long amount) throws Exception {
        bank.answer = answer;
        return mvc.perform(post("/wallet/withdraw").contentType(MediaType.APPLICATION_JSON)
                .content("{\"user\":\"alice\",\"amount\":" + amount + "}"));
    }

    private void settle(String answer) throws Exception {
        bank.answer = answer;
        shop.settlePending();
    }

    private void assertBooks(long wallet, List<Long> paid, List<Long> pending) {
        assertThat(shop.balance("alice")).isEqualTo(wallet);
        assertThat(shop.payouts("alice", "paid")).isEqualTo(paid);
        assertThat(shop.payouts("alice", "pending")).isEqualTo(pending);
    }

    @Test
    void refusedPayoutPutsTheMoneyBackAndDoesNotUseTheDailyLimit() throws Exception {
        for (int i = 0; i < 2; i++) {
            withdraw("refused", 5_000).andExpect(status().isBadGateway())
                    .andExpect(jsonPath("$.detail").value("payout refused, nothing was taken"));
        }
        assertBooks(10_000, List.of(), List.of());
    }

    @Test
    void payoutThatTimesOutAfterTheBankPaidIsNotRefunded() throws Exception {
        withdraw("timeout", 5_000).andExpect(status().isAccepted())
                .andExpect(jsonPath("$.payout").value("pending")).andExpect(jsonPath("$.balance").value(5_000));
        withdraw("timeout", 5_000).andExpect(status().isTooManyRequests());     // held money counts against the limit
        mvc.perform(get("/payouts/alice")).andExpect(jsonPath("$.pending[0]").value(5_000));
        settle("paid");
        assertThat(bank.asked).hasSize(1);                      // too early: the first call might still be running
        clock.now = clock.now.plusSeconds(30);
        settle("paid");
        assertBooks(5_000, List.of(5_000L), List.of());
        assertThat(bank.asked).hasSize(2);
        assertThat(bank.paid).hasSize(1).containsKey(bank.asked.get(1));        // the same reference, paid once
    }

    @ParameterizedTest
    @CsvSource({"refused, 10000, 0, 0", "paid, 5000, 1, 0", "lost, 5000, 0, 1"})
    void threeSettlersAtOnceRefundOrPayOnlyOnce(String answer, long wallet, int paid, int pending) throws Exception {
        withdraw("lost", 5_000).andExpect(status().isAccepted());
        clock.now = clock.now.plusSeconds(60);
        bank.together = new CyclicBarrier(3);                   // nobody gets an answer before all three asked
        Callable<Void> settler = () -> { settle(answer); return null; };
        try (ExecutorService pool = Executors.newFixedThreadPool(3)) {
            for (Future<Void> f : pool.invokeAll(List.of(settler, settler, settler))) f.get();
        }
        assertThat(bank.asked).hasSize(4);
        assertBooks(wallet, Collections.nCopies(paid, 5_000L), Collections.nCopies(pending, 5_000L));
        assertThat(bank.paid).hasSize(paid);
    }

    @Test
    void crashBetweenHoldAndPayoutIsSettledLater() throws Exception {
        assertThatThrownBy(() -> withdraw("killed", 4_000)).hasRootCauseInstanceOf(InterruptedException.class);
        assertBooks(6_000, List.of(), List.of(4_000L));
        clock.now = clock.now.plusSeconds(60);
        settle("paid");
        assertBooks(6_000, List.of(4_000L), List.of());
    }

    @Test
    void refundAfterMidnightDoesNotRaiseTheNewDaysLimit() throws Exception {
        clock.now = Instant.parse("2026-03-01T23:59:00Z");
        withdraw("lost", 5_000).andExpect(status().isAccepted());
        clock.now = clock.now.plusSeconds(120);
        withdraw("paid", 5_000).andExpect(status().isOk());     // the next day has its own 5,000
        settle("refused");
        assertBooks(5_000, List.of(5_000L), List.of());
        withdraw("paid", 1).andExpect(status().isTooManyRequests());
    }

    @Test
    void payoutOlderThanTheBanksMemoryIsLeftToAPerson() throws Exception {
        withdraw("timeout", 5_000).andExpect(status().isAccepted());
        clock.now = clock.now.plus(Duration.ofHours(24));
        settle("paid");
        assertThat(bank.asked).hasSize(1);
        assertBooks(5_000, List.of(), List.of(5_000L));
    }

    @Test
    void runningAppSettlesInTheBackground() throws Exception {
        try (var ctx = SpringApplication.run(ShopApplication.class, "--server.port=0", "--shop.settle-every-ms=50")) {
            ctx.getBean(JdbcTemplate.class).update("INSERT INTO payouts (ref, owner, amount, limit_day, created, status) "
                    + "VALUES ('left-by-a-crash', 'alice', 1000, '2026-03-01', ?, 'pending')", Instant.now().getEpochSecond() - 60);
            Shop running = ctx.getBean(Shop.class);
            long deadline = System.currentTimeMillis() + 10_000;
            while (running.payouts("alice", "paid").isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(20);
            assertThat(running.payouts("alice", "paid")).containsExactly(1_000L);
        }
    }
}
