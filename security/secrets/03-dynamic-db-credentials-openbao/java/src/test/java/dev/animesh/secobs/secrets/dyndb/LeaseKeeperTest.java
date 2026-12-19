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
            if (path.startsWith("/v1/database/creds/")) {
                String lease = "database/creds/orders-app/" + (created.size() + 1);
                created.put(lease, clock.get());
                reply = "{\"lease_id\":\"" + lease + "\",\"lease_duration\":30,\"data\":{\"username\":\"v-orders-"
                        + created.size() + "\",\"password\":\"" + UUID.randomUUID() + "\"}}";
            } else if (path.equals("/v1/sys/leases/renew")) {
                var req = JSON.readTree(body);
                long remaining = (created.get(req.get("lease_id").asString()) + 90_000 - clock.get()) / 1000;
                reply = "{\"lease_duration\":" + Math.min(req.get("increment").asLong(), remaining) + "}";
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
