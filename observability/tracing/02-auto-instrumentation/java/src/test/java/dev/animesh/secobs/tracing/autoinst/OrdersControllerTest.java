/*
 * The orders service without the agent: the behaviour the spans describe.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.tracing.autoinst;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class OrdersControllerTest {
    @LocalServerPort
    int port;

    @Autowired
    OrdersController controller;

    RestClient client() {
        return RestClient.create("http://127.0.0.1:" + port);
    }

    @Test
    void anOrderLooksUpItsStockOverHttp() {
        assertThat(client().get().uri("/orders/7").retrieve().body(Map.class))
                .containsEntry("sku", "A1").containsEntry("in_stock", true);
        assertThat(client().get().uri("/orders/8").retrieve().body(Map.class)).containsEntry("in_stock", false);
        assertThat(controller.inventoryUrl()).isEqualTo("http://127.0.0.1:" + port);
    }

    @Test
    void unknownOrdersAndSkusAre404() {
        assertThat(org.junit.jupiter.api.Assertions.assertThrows(HttpClientErrorException.NotFound.class,
                () -> client().get().uri("/orders/99").retrieve().body(Map.class))).isNotNull();
        assertThat(org.junit.jupiter.api.Assertions.assertThrows(HttpClientErrorException.NotFound.class,
                () -> client().get().uri("/inventory/ZZ").retrieve().body(Map.class))).isNotNull();
        assertThat(client().get().uri("/healthz").retrieve().body(Map.class)).containsEntry("status", "ok");
    }

    @Test
    void mainStarts() {
        // No web server, so the context it leaves behind holds no port and no non-daemon thread.
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(
                () -> OrdersApplication.main(new String[] {"--spring.main.web-application-type=none"}));
    }
}
