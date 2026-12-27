/*
 * The keeper and the OpenBao client against a small in-process fake of OpenBao's HTTP API and a fake clock.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class LeaseKeeperTest {

    static final JsonMapper JSON = JsonMapper.builder().build();
    final AtomicLong clock = new AtomicLong(1_000_000);
    final Map<String, Long> created = new HashMap<>();
    final Map<String, Long> expires = new HashMap<>();
    final List<String> calls = new ArrayList<>();
    volatile int broken;                // an HTTP status the fake answers instead of working; 0: it works
    final List<String> revoked = new ArrayList<>();
    final List<String> writes = new ArrayList<>();
    HttpServer server;
    OpenBaoClient bao;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/", ex -> {
            String path = ex.getRequestURI().getPath();
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String reply;
            int status = 200;
            calls.add(path);
            if (broken != 0) {
                status = broken;
                reply = "{\"errors\":[\"broken on purpose\"]}";
            } else if (path.startsWith("/v1/database/creds/")) {
                String lease = "database/creds/orders-app/" + (created.size() + 1);
                created.put(lease, clock.get());
                expires.put(lease, clock.get() + 30_000);
                reply = "{\"lease_id\":\"" + lease + "\",\"lease_duration\":30,\"data\":{\"username\":\"v-orders-"
                        + created.size() + "\",\"password\":\"" + UUID.randomUUID() + "\"}}";
            } else if (path.equals("/v1/sys/leases/renew")) {
                var req = JSON.readTree(body);
                String lease = req.get("lease_id").asString();
                if (revoked.contains(lease) || clock.get() >= expires.get(lease)) {
                    status = 400;               // word for word what OpenBao 2.7.4 answers
                    reply = "{\"errors\":[\"lease not found\"]}";
                } else {
                    long ttl = Math.min(req.get("increment").asLong(), (created.get(lease) + 90_000 - clock.get()) / 1000);
                    expires.put(lease, clock.get() + ttl * 1000);
                    reply = "{\"lease_duration\":" + ttl + "}";
                }
            } else if (path.equals("/v1/sys/leases/revoke")) {
                revoked.add(JSON.readTree(body).get("lease_id").asString());
                reply = "";
            } else if (path.equals("/v1/fail")) {
                status = 500;
                reply = "{\"errors\":[\"boom\"]}";
            } else {
                writes.add(ex.getRequestMethod() + " " + path);
                reply = "";
            }
            byte[] out = reply.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(status, out.length == 0 ? -1 : out.length);
            if (out.length > 0) {
                ex.getResponseBody().write(out);
            }
            ex.close();
        });
        server.start();
        bao = new OpenBaoClient("http://127.0.0.1:" + server.getAddress().getPort() + "/", "dev-only-not-a-secret",
                clock::get);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void renewsThenRotatesBeforeMaxTtlAndRevokesTheOldUser() {
        LeaseKeeper keeper = new LeaseKeeper(bao, "orders-app", 30, clock::get);
        List<String> actions = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            clock.addAndGet(1000);
            String a = keeper.tick();
            if (!a.equals("wait")) {
                actions.add((i + 1) + ":" + a);
            }
        }
        assertThat(actions).containsExactly("20:renewed", "40:renewed", "60:renewed", "80:renewed-capped", "88:rotated");
        assertThat(keeper.current().username()).isEqualTo("v-orders-2");
        assertThat(revoked).containsExactly("database/creds/orders-app/1");
        assertThat(keeper.renewals()).isEqualTo(4);
        assertThat(keeper.rotations()).isEqualTo(1);
        keeper.revoke();
        assertThat(revoked).containsExactly("database/creds/orders-app/1", "database/creds/orders-app/2");
    }

    /** One tick per simulated second; failed ticks are listed as "failed". */
    private List<String> run(LeaseKeeper keeper, int seconds) {
        List<String> actions = new ArrayList<>();
        for (int i = 0; i < seconds; i++) {
            clock.addAndGet(1000);
            try {
                actions.add(keeper.tick());
            } catch (IllegalStateException e) {
                actions.add("failed");
            }
        }
        return actions;
    }

    private long asked(String path) {
        return calls.stream().filter(path::equals).count();
    }

    @Test
    void outageLongerThanTheLeaseEndsWithANewUser() throws Exception {
        LeaseKeeper keeper = new LeaseKeeper(bao, "orders-app", 30, clock::get);
        broken = 503;
        assertThat(run(keeper, 29)).containsOnly("wait", "failed");
        assertThat(keeper.live().username()).isEqualTo("v-orders-1");       // unreachable, but the lease still lives
        long renewals = asked("/v1/sys/leases/renew");
        assertThat(renewals).isPositive();
        run(keeper, 300);
        assertThat(asked("/v1/sys/leases/renew")).isEqualTo(renewals);      // a dead lease is not renewed any more
        assertThat(asked("/v1/database/creds/orders-app") - 1).isBetween(10L, 25L);     // 300 s, not 300 tries
        RotatingDataSource ds = new RotatingDataSource(keeper, "jdbc:postgresql://127.0.0.1:1/orders");
        assertThatThrownBy(ds::getConnection).hasMessageContaining("lease of v-orders-1 ran out");
        broken = 0;
        List<String> actions = run(keeper, 60);
        actions.removeIf("wait"::equals);
        assertThat(actions).startsWith("reissued").doesNotContain("failed");
        assertThat(keeper.live().username()).isEqualTo("v-orders-2");
        assertThat(created).hasSize(2);                                     // one new user, not one per retry
    }

    @Test
    void outageShorterThanTheLeaseKeepsTheUser() throws Exception {
        LeaseKeeper keeper = new LeaseKeeper(bao, "orders-app", 30, clock::get);
        broken = 503;
        assertThat(run(keeper, 24)).contains("failed");
        broken = 0;
        assertThat(run(keeper, 6)).contains("renewed").doesNotContain("reissued");
        assertThat(keeper.live().username()).isEqualTo("v-orders-1");
    }

    @Test
    void revokedLeaseIsReplacedAndAFailedRevokeDoesNotUndoTheSwitch() throws Exception {
        LeaseKeeper keeper = new LeaseKeeper(bao, "orders-app", 30, clock::get);
        bao.revoke(keeper.current());
        List<String> actions = run(keeper, 21);
        actions.removeIf("wait"::equals);
        assertThat(actions).containsExactly("reissued");
        OpenBaoClient cannotRevoke = new OpenBaoClient("http://127.0.0.1:" + server.getAddress().getPort(), "t", clock::get) {
            @Override public void revoke(Credentials c) {
                throw new IllegalStateException("OpenBao unreachable");
            }
        };
        LeaseKeeper other = new LeaseKeeper(cannotRevoke, "orders-app", 30, clock::get);
        assertThat(run(other, 90)).contains("rotated").doesNotContain("failed");
        assertThat(other.live().username()).isEqualTo("v-orders-4");
    }

    @Test
    void refusedRenewalKeepsTheLiveUserUntilANewOneIsInHand() throws Exception {
        LeaseKeeper keeper = new LeaseKeeper(bao, "orders-app", 30, clock::get);
        broken = 400;           // with Postgres down OpenBao answers a renewal with 400 too, and cannot issue either
        assertThat(run(keeper, 24)).contains("failed");
        assertThat(keeper.live().username()).isEqualTo("v-orders-1");
        broken = 0;
        assertThat(run(keeper, 6)).contains("renewed").doesNotContain("reissued");
    }

    @Test
    void credentialsNeverPrintThePassword() {
        Credentials c = bao.issue("orders-app");
        assertThat(c.toString()).doesNotContain(c.password()).contains("v-orders-1").contains("ttl=30s");
        assertThat(c.expiresAtMillis()).isEqualTo(clock.get() + 30_000);
    }

    @Test
    void errorsAreReportedWithStatus() {
        assertThatThrownBy(() -> bao.call("GET", "/v1/fail", null)).hasMessageContaining("500");
        OpenBaoClient down = new OpenBaoClient("http://127.0.0.1:1", "t", clock::get);
        assertThatThrownBy(() -> down.issue("orders-app")).hasMessageContaining("unreachable");
    }

    @Test
    void bootstrapWritesEngineConnectionRoleAndRotatesRoot() {
        EngineBootstrap.configure(bao, "postgresql://{{username}}:{{password}}@orders-db:5432/orders", "postgres",
                "admin-from-test", "4s", "12s");
        assertThat(writes).containsExactly("POST /v1/sys/mounts/database", "POST /v1/database/config/orders-db",
                "POST /v1/database/roles/orders-app", "POST /v1/database/rotate-root/orders-db");
        assertThat(EngineBootstrap.REVOCATION.get(0)).startsWith("SELECT pg_terminate_backend");
        assertThat(bao.write("sys/health", null).isEmpty()).isTrue();
    }

    @Test
    void dataSourceUsesTheCurrentUserOnly() {
        LeaseKeeper keeper = new LeaseKeeper(bao, "orders-app", 30, clock::get);
        RotatingDataSource ds = new RotatingDataSource(keeper, "jdbc:postgresql://127.0.0.1:1/orders?connectTimeout=1");
        assertThatThrownBy(ds::getConnection).isInstanceOf(SQLException.class);
        assertThatThrownBy(() -> ds.getConnection("postgres", "x")).hasMessageContaining("from OpenBao");
        assertThat(new DyndbProperties("http://b", "tok", "r", 5, "jdbc:x").toString()).doesNotContain("tok");
    }
}
