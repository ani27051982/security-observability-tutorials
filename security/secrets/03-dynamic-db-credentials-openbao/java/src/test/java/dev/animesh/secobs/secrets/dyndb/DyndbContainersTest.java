/*
 * The Spring Boot app against a real OpenBao and Postgres (Testcontainers): it writes as a dynamic user,
 * keeps working across rotations and after an outage longer than its lease, and an unrenewed user stops working.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.json.JsonMapper;

@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(properties = {"orders.lease-increment=4", "orders.tick-millis=200"})
@AutoConfigureMockMvc
class DyndbContainersTest {

    static final String ROOT_TOKEN = "dev-only-not-a-secret";
    static final String PG_ADMIN = "dev-only-postgres-admin";
    static final Network NET = Network.newNetwork();
    static final GenericContainer<?> PG = new GenericContainer<>("postgres:18.1").withNetwork(NET)
            .withNetworkAliases("orders-db").withEnv("POSTGRES_PASSWORD", PG_ADMIN).withEnv("POSTGRES_DB", "orders")
            .withExposedPorts(5432)
            .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*", 2));
    static final GenericContainer<?> BAO = new GenericContainer<>("openbao/openbao:2.7.4").withNetwork(NET)
            .withEnv("BAO_DEV_ROOT_TOKEN_ID", ROOT_TOKEN).withEnv("BAO_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
            .withCreateContainerCmdModifier(c -> c.getHostConfig().withCapAdd(com.github.dockerjava.api.model.Capability.IPC_LOCK))
            .withExposedPorts(8200).waitingFor(Wait.forHttp("/v1/sys/health").forPort(8200));

    static {
        PG.start();
        BAO.start();
        try {
            PG.execInContainer("psql", "-U", "postgres", "-d", "orders", "-c",
                    "CREATE TABLE orders (id serial PRIMARY KEY, item text NOT NULL, created_by text NOT NULL)");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        EngineBootstrap.configure(baoClient(), "postgresql://{{username}}:{{password}}@orders-db:5432/orders?sslmode=disable",
                "postgres", PG_ADMIN, "4s", "12s");
    }

    static OpenBaoClient baoClient() {
        return new OpenBaoClient("http://" + BAO.getHost() + ":" + BAO.getMappedPort(8200), ROOT_TOKEN,
                System::currentTimeMillis);
    }

    static String jdbcUrl() {
        return "jdbc:postgresql://" + PG.getHost() + ":" + PG.getMappedPort(5432) + "/orders";
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("orders.bao-addr", () -> "http://" + BAO.getHost() + ":" + BAO.getMappedPort(8200));
        r.add("orders.bao-token", () -> ROOT_TOKEN);
        r.add("orders.jdbc-url", DyndbContainersTest::jdbcUrl);
    }

    @Autowired
    MockMvc mvc;

    @Test
    void appWritesAsDynamicUsersAcrossRotations() throws Exception {
        JsonMapper json = JsonMapper.builder().build();
        Set<String> users = new HashSet<>();
        long end = System.currentTimeMillis() + 16_000;
        while (System.currentTimeMillis() < end) {
            String body = mvc.perform(post("/orders").param("item", "book")).andReturn().getResponse().getContentAsString();
            users.add(json.readTree(body).get("created_by").asString());
            Thread.sleep(500);
        }
        assertThat(users).hasSizeGreaterThanOrEqualTo(2).allMatch(u -> u.startsWith("v-"));
        String info = mvc.perform(get("/db-user")).andReturn().getResponse().getContentAsString();
        assertThat(json.readTree(info).get("rotations").asInt()).isPositive();
    }

    @Test
    void appGetsANewUserAfterAnOutageLongerThanItsLease() throws Exception {
        JsonMapper json = JsonMapper.builder().build();
        String before = json.readTree(mvc.perform(get("/db-user")).andReturn().getResponse().getContentAsString())
                .get("username").asString();
        var docker = BAO.getDockerClient();
        docker.pauseContainerCmd(BAO.getContainerId()).exec();
        try {
            Thread.sleep(8_000);                // twice the TTL
        } finally {
            docker.unpauseContainerCmd(BAO.getContainerId()).exec();
        }
        String user = null;
        long end = System.currentTimeMillis() + 30_000;
        while (user == null && System.currentTimeMillis() < end) {
            try {
                user = json.readTree(mvc.perform(post("/orders").param("item", "book")).andReturn().getResponse()
                        .getContentAsString()).get("created_by").asString();
            } catch (jakarta.servlet.ServletException e) {
                Thread.sleep(200);              // no live user yet
            }
        }
        assertThat(user).startsWith("v-").isNotEqualTo(before);
    }

    @Test
    void anUnrenewedUserStopsWorking() throws Exception {
        Credentials c = baoClient().issue("orders-app");
        DriverManager.getConnection(jdbcUrl(), c.username(), c.password()).close();
        Thread.sleep(8_000);
        assertThatThrownBy(() -> DriverManager.getConnection(jdbcUrl(), c.username(), c.password()))
                .isInstanceOf(SQLException.class);
    }
}
