// Deny-list TTL, token versions, lookups per request and refresh reuse detection on a fake clock.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.revocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class RevocationTest {
    final long[] t = {1_800_000_000L};

    TokenService service(Stores.DenyList deny, boolean checks) throws Exception {
        return new TokenService(deny, new Stores.Versions(), () -> t[0], 300, 30, checks, checks);
    }

    @Test
    void logoutDeniesTheJtiUntilTheTokenWouldExpire() throws Exception {
        Stores.DenyList deny = new Stores.DenyList(() -> t[0], 30);
        TokenService svc = service(deny, true);
        String token = svc.issue("alice");
        assertThat(svc.verify(token).getSubject()).isEqualTo("alice");
        svc.revoke(token);
        assertThatThrownBy(() -> svc.verify(token)).isInstanceOf(TokenService.Revoked.class).hasMessageContaining("deny-list");
        t[0] += 329;
        assertThat(deny.size()).isEqualTo(1);
        t[0] += 1;
        assertThat(deny.size()).isZero();
        assertThat(deny.peak()).isEqualTo(1);
        assertThatThrownBy(() -> svc.verify(token)).hasMessageContaining("expired");
        deny.revoke("dead", t[0] - 100);
        assertThat(deny.size()).isZero();
    }

    @Test
    void logoutEverywhereKillsOnlyThatUsersTokens() throws Exception {
        TokenService svc = service(new Stores.DenyList(() -> t[0], 30), true);
        String laptop = svc.issue("alice");
        String bob = svc.issue("bob");
        assertThat(svc.revokeAll("alice")).isEqualTo(1);
        assertThatThrownBy(() -> svc.verify(laptop)).hasMessageContaining("version");
        assertThat(svc.verify(bob).getSubject()).isEqualTo("bob");
        assertThat(svc.verify(svc.issue("alice")).getClaim("ver")).isEqualTo(1L);
        assertThat(svc.lookups()).isEqualTo(6);
    }

    @Test
    void withoutChecksARevokedTokenStillWorks() throws Exception {
        TokenService svc = service(new Stores.DenyList(() -> t[0], 30), false);
        String token = svc.issue("alice");
        svc.revoke(token);
        svc.revokeAll("alice");
        assertThat(svc.verify(token).getSubject()).isEqualTo("alice");
        assertThat(svc.lookups()).isZero();
    }

    @Test
    void foreignAndMalformedTokensAreRejected() throws Exception {
        TokenService a = service(new Stores.DenyList(() -> t[0], 30), true);
        TokenService b = service(new Stores.DenyList(() -> t[0], 30), true);
        assertThatThrownBy(() -> a.verify(b.issue("alice"))).hasMessageContaining("bad signature");
        assertThatThrownBy(() -> a.verify("garbage")).hasMessageContaining("malformed");
    }

    @Test
    void refreshRotationAndReuseDetection() throws Exception {
        RefreshTokens rt = new RefreshTokens(() -> t[0], 3600);
        String first = rt.issue("alice");
        RefreshTokens.Rotated second = rt.rotate(first);
        assertThat(second.sub()).isEqualTo("alice");
        assertThatThrownBy(() -> rt.rotate(first)).isInstanceOf(RefreshTokens.ReuseDetected.class);
        assertThatThrownBy(() -> rt.rotate(second.refreshToken())).isInstanceOf(RefreshTokens.InvalidRefresh.class);
        String fourth = rt.issue("bob");
        assertThat(rt.revoke(fourth)).isTrue();
        assertThat(rt.revoke("never-issued")).isFalse();
        assertThatThrownBy(() -> rt.rotate(fourth)).isInstanceOf(RefreshTokens.InvalidRefresh.class);
        String third = rt.issue("alice");
        t[0] += 3600;
        assertThatThrownBy(() -> rt.rotate(third)).isInstanceOf(RefreshTokens.InvalidRefresh.class);
        assertThat(rt.revokeUser("alice")).isEqualTo(2);
    }
}
