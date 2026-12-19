// A failed payout puts the reserved money back: the compensation path of the fixed shop.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a06.fixed;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.server.ResponseStatusException;

@SpringBootTest
class PayoutFailureTest {
    @MockitoBean PayoutProvider payouts;
    @Autowired Shop shop;

    @Test
    void failedPayoutRefundsAndDoesNotUseTheDailyLimit() throws Exception {
        doThrow(new IllegalStateException("bank unavailable")).when(payouts).pay(anyString(), anyLong());
        for (int i = 0; i < 2; i++) {
            try {
                shop.withdraw("alice", 5_000);
            } catch (ResponseStatusException e) {
                assertThat(e.getStatusCode().value()).isEqualTo(502);
            }
        }
        assertThat(shop.balance("alice")).isEqualTo(10_000);
        assertThat(shop.payouts("alice")).isEmpty();
    }

    @Test
    void realProviderJustWaits() throws Exception {
        new PayoutProvider(1).pay("alice", 1);
    }
}
