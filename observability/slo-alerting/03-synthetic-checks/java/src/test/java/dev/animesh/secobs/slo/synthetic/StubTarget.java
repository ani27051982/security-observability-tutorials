/*
 * A stand-in for the app under test (the JDK's HttpServer) with the same chaos modes as target.py.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.synthetic;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

final class StubTarget implements AutoCloseable {

    volatile String mode = "ok";
    volatile int slowMs = 0;
    private final HttpServer server;

    StubTarget() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/healthz", ex -> {
            switch (mode) {
                case "down" -> send(ex, 503, "{\"status\":\"down\"}");
                case "wrong_body" -> send(ex, 200, "{\"status\":\"degraded\"}");
                default -> send(ex, 200, "{\"status\": \"ok\"}");
            }
        });
        server.createContext("/orders", ex -> {
            if (ex.getRequestMethod().equals("POST")) {
                if (mode.equals("down")) {
                    send(ex, 503, "{}");
                } else if (mode.equals("no_id")) {
                    send(ex, 201, "<html>");
                } else {
                    sleep();
                    send(ex, 201, "{\"id\": 7, \"sku\": \"SYNTHETIC-1\"}");
                }
            } else if (mode.equals("read_fails")) {
                send(ex, 404, "{}");
            } else {
                send(ex, 200, mode.equals("wrong_body") ? "{\"id\":7,\"sku\":\"WRONG\"}" : "{\"id\":7,\"sku\":\"SYNTHETIC-1\"}");
            }
        });
        server.start();
    }

    String base() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private void sleep() {
        try {
            Thread.sleep(slowMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
