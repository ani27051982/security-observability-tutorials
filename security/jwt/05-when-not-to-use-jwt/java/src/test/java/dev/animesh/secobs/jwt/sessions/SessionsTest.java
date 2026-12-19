// Sessions revoke now, JWTs live until exp; the decision table. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.sessions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.animesh.secobs.jwt.sessions.Decision.Need;
import java.util.EnumSet;
import java.util.List;
import org.junit.jupiter.api.Test;

class SessionsTest {
    final long[] t = {1_800_000_000L};

    @Test
    void sessionTimeoutsAndRevocation() {
        SessionStore store = new SessionStore(() -> t[0], 1800, 3600);
        String sid = store.create("alice", List.of());
        assertThat(sid).hasSize(43);
        t[0] += 1799;
        assertThat(store.get(sid)).isNotNull();
        t[0] += 1799;
        assertThat(store.get(sid)).isNotNull();
        t[0] += 3;
        assertThat(store.get(sid)).isNull();
        String idle = store.create("bob", List.of());
        t[0] += 1801;
        assertThat(store.get(idle)).isNull();
        String a = store.create("alice", List.of());
        store.create("alice", List.of());
        assertThat(store.revokeUser("alice")).isEqualTo(2);
        assertThat(store.get(a)).isNull();
        assertThat(store.revoke(null)).isFalse();
        assertThat(store.get(null)).isNull();
    }

    @Test
    void jwtSurvivesUntilExp() throws Exception {
        JwtAuth auth = new JwtAuth(() -> t[0], 900);
        String token = auth.issue("alice", List.of("orders:read"));
        t[0] += 899;
        assertThat(auth.verify(token).getSubject()).isEqualTo("alice");
        t[0] += 1;
        assertThatThrownBy(() -> auth.verify(token)).hasMessageContaining("expired");
        JwtAuth other = new JwtAuth(() -> t[0], 900);
        assertThatThrownBy(() -> auth.verify(other.issue("x", List.of()))).hasMessageContaining("bad signature");
    }

    @Test
    void giantTokensOutgrowCookiesAndHeaderLines() throws Exception {
        JwtAuth auth = new JwtAuth(() -> t[0], 900);
        assertThat(auth.issue("a", SessionsController.permissions(60)).length()).isLessThan(4096);
        assertThat(auth.issue("a", SessionsController.permissions(300)).length()).isGreaterThan(8192);
        assertThat(SessionsController.permissions(300)).doesNotHaveDuplicates().startsWith("orders:read:region-00");
    }

    @Test
    void decisionTable() {
        assertThat(Decision.recommend(EnumSet.noneOf(Need.class))).isEqualTo("server session");
        assertThat(Decision.recommend(Need.BROWSER_FIRST_PARTY, Need.MANY_INDEPENDENT_VERIFIERS)).startsWith("server session in");
        assertThat(Decision.recommend(Need.MANY_INDEPENDENT_VERIFIERS, Need.LARGE_AUTHORIZATION_DATA)).startsWith("opaque");
        for (Decision.Rule r : Decision.RULES) {
            assertThat(Decision.recommend(r.when())).isEqualTo(r.use());
        }
    }
}
