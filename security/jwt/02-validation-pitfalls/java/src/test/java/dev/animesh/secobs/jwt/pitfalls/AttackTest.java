// Every attack is accepted by the naive validator and rejected by the strict one. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.pitfalls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class AttackTest {
    static final long[] T = {1_800_000_000L};
    static Lab lab;

    @BeforeAll
    static void setUp() throws Exception {
        lab = new Lab(() -> T[0]);
    }

    @Test
    void legitimateTokenPassesAllThree() throws Exception {
        String t = lab.issue("alice");
        assertThat(lab.naiveSql.validate(t)).containsEntry("sub", "alice");
        assertThat(lab.naiveFiles.validate(t)).containsEntry("sub", "alice");
        assertThat(lab.strict.validate(t).getSubject()).isEqualTo("alice");
    }

    @Test
    void algNone() throws Exception {
        assertThat(lab.naiveSql.validate(Attacks.algNone())).containsEntry("role", "admin");
        assertThatThrownBy(() -> lab.strict.validate(Attacks.algNone())).hasMessageContaining("unsecured");
    }

    @Test
    void algorithmConfusion() throws Exception {
        String forged = Attacks.algConfusion(lab.publicPem);
        assertThat(lab.naiveSql.validate(forged)).containsEntry("role", "admin");
        assertThat(lab.naiveFiles.validate(forged)).containsEntry("role", "admin");
        assertThatThrownBy(() -> lab.strict.validate(forged)).hasMessageContaining("Another algorithm expected");
    }

    @Test
    void kidPathTraversal() throws Exception {
        String forged = Attacks.kidTraversal(Lab.ROBOTS);
        assertThat(lab.naiveFiles.validate(forged)).containsEntry("role", "admin");
        assertThatThrownBy(() -> lab.naiveSql.validate(forged)).isInstanceOf(NaiveValidator.Rejected.class);
        assertThatThrownBy(() -> lab.strict.validate(forged)).hasMessageContaining("malformed kid");
    }

    @Test
    void kidSqlInjection() throws Exception {
        String forged = Attacks.kidSql();
        assertThat(lab.naiveSql.validate(forged)).containsEntry("role", "admin");
        assertThatThrownBy(() -> lab.strict.validate(forged)).hasMessageContaining("malformed kid");
        KeyStores.Lookup safe = KeyStores.safeSql(lab.db);
        assertThatThrownBy(() -> safe.lookup("nope' UNION SELECT 'attacker-key")).hasMessageContaining("malformed");
        assertThatThrownBy(() -> safe.lookup("rsa-2")).hasMessageContaining("no key");
        assertThat(new String(safe.lookup("rsa-1"))).isEqualTo(lab.publicPem);
    }

    @Test
    void missingAndWrongClaims() throws Exception {
        Map<String, Object> noExtra = Map.of();
        String otherAud = lab.issue("alice", 300, "billing-api", Lab.ISSUER, 0, noExtra);
        String otherIss = lab.issue("alice", 300, Lab.AUDIENCE, "https://tenant-b.issuer.lab.test", 0, noExtra);
        for (String t : new String[] {otherAud, otherIss}) {
            assertThat(lab.naiveSql.validate(t)).containsEntry("sub", "alice");
            assertThatThrownBy(() -> lab.strict.validate(t)).isInstanceOf(StrictValidator.Rejected.class);
        }
        String noExp = Attacks.hs256("{\"alg\":\"HS256\",\"kid\":\"nope' UNION SELECT 'k\"}", "{\"sub\":\"a\"}", "k".getBytes());
        assertThat(lab.naiveSql.validate(noExp)).containsEntry("sub", "a");
        for (String claim : new String[] {"exp", "iat", "iss", "aud", "sub"}) { // well signed, one claim short
            Map<String, Object> without = new HashMap<>();
            without.put(claim, null);
            String t = lab.issue("alice", 300, Lab.AUDIENCE, Lab.ISSUER, 0, without);
            assertThat(lab.naiveSql.validate(t)).doesNotContainKey(claim);
            assertThatThrownBy(() -> lab.strict.validate(t)).as(claim).isInstanceOf(StrictValidator.Rejected.class);
        }
    }

    @Test
    void expiryLeewayAndClockSkew() throws Exception {
        Map<String, Object> none = Map.of();
        String hourAgo = lab.issue("alice", 300, Lab.AUDIENCE, Lab.ISSUER, -3600, none);
        assertThat(lab.naiveSql.validate(hourAgo)).containsEntry("sub", "alice");
        assertThatThrownBy(() -> lab.strict.validate(hourAgo)).hasMessageContaining("Expired");
        assertThat(lab.strict.validate(lab.issue("alice", 300, Lab.AUDIENCE, Lab.ISSUER, -310, none)).getSubject()).isEqualTo("alice");
        assertThat(lab.strict.validate(lab.issue("alice", 300, Lab.AUDIENCE, Lab.ISSUER, 20, none)).getSubject()).isEqualTo("alice");
        String ahead90 = lab.issue("alice", 300, Lab.AUDIENCE, Lab.ISSUER, 90, none);
        assertThatThrownBy(() -> lab.strict.validate(ahead90)).hasMessageContaining("future");
        String longLived = lab.issue("alice", 30 * 86400, Lab.AUDIENCE, Lab.ISSUER, 0, none);
        assertThatThrownBy(() -> lab.strict.validate(longLived)).hasMessageContaining("lifetime");
        Map<String, Object> nbf = new HashMap<>();
        nbf.put("nbf", new java.util.Date((T[0] + 120) * 1000));
        String notYet = lab.issue("alice", 300, Lab.AUDIENCE, Lab.ISSUER, 0, nbf);
        assertThatThrownBy(() -> lab.strict.validate(notYet)).isInstanceOf(StrictValidator.Rejected.class);
    }

    @Test
    void naiveRejectsOnlyWhatItCannotParse() throws Exception {
        assertThatThrownBy(() -> lab.naiveSql.validate("a.b")).hasMessageContaining("three");
        assertThatThrownBy(() -> lab.naiveSql.validate("x.y.z")).isInstanceOf(NaiveValidator.Rejected.class);
        String ps = Attacks.seg("{\"alg\":\"PS256\",\"kid\":\"rsa-1\"}") + "." + Attacks.seg("{}") + ".AA";
        assertThatThrownBy(() -> lab.naiveSql.validate(ps)).hasMessageContaining("unsupported");
        String wrongHmac = Attacks.hs256("{\"alg\":\"HS256\",\"kid\":\"rsa-1\"}", "{}", "wrong".getBytes());
        assertThatThrownBy(() -> lab.naiveSql.validate(wrongHmac)).hasMessageContaining("bad HMAC");
        String legit = lab.issue("alice");
        String bad = legit.substring(0, legit.lastIndexOf('.') + 1) + Attacks.seg("x".repeat(256));
        assertThatThrownBy(() -> lab.naiveSql.validate(bad)).hasMessageContaining("bad signature");
        String unknown = Attacks.hs256("{\"alg\":\"HS256\",\"kid\":\"nope\"}", "{}", "k".getBytes());
        assertThatThrownBy(() -> lab.naiveSql.validate(unknown)).isInstanceOf(NaiveValidator.Rejected.class);
    }

    @Test
    void strictRefusesAHugeLeewayAndGarbage() {
        assertThatThrownBy(() -> new StrictValidator(lab.rsa.toPublicJWK(), "i", "a", 86400, 3600, () -> 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> lab.strict.validate("garbage")).isInstanceOf(StrictValidator.Rejected.class);
    }
}
