// A real HTTP introspection service for the tests (JDK HttpServer) whose failure mode the test picks.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a10.fixed;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

final class StubIntrospection {
    enum Mode { NORMAL, SLOW, GARBAGE, NO_FIELD, ERROR_500, DROP }

    static volatile Mode mode = Mode.NORMAL;
    static final HttpServer SERVER = start();

    private StubIntrospection() {}

    static String url() {
        return "http://127.0.0.1:" + SERVER.getAddress().getPort() + "/introspect";
    }

    private static HttpServer start() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            s.createContext("/introspect", ex -> {
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String reply = switch (mode) {
                    case GARBAGE -> "<html>502 Bad Gateway</html>";
                    case NO_FIELD -> "{\"scope\":\"reports\"}";
                    default -> "{\"active\":" + body.equals("token=good-token") + "}";
                };
                if (mode == Mode.DROP) {                 // the connection dies without an answer
                    ex.close();
                    return;
                }
                if (mode == Mode.SLOW) sleep(3000);
                byte[] bytes = reply.getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(mode == Mode.ERROR_500 ? 500 : 200, bytes.length);
                ex.getResponseBody().write(bytes);
                ex.close();
            });
            s.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
            s.start();
            return s;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
