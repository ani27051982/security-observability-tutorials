// Lesson 01 (Java): RFC 8628 section 3.5 polling: wait, honour authorization_pending and slow_down (+5 s).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.flows;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;

/** Polls the token endpoint for the device grant. HTTP, sleep and clock are injected for tests. */
public final class DevicePoller {
    public static final String DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

    /** One call to the token endpoint: the HTTP status and the parsed JSON body. */
    public record Response(int status, Map<String, Object> body) {
    }

    public interface TokenEndpoint {
        Response post(Map<String, String> form);
    }

    public interface Sleeper {
        void sleep(long seconds) throws InterruptedException;
    }

    public record Poll(long waited, int status, String error) {
    }

    public record Result(Map<String, Object> tokens, List<Poll> polls) {
    }

    public static final class DeviceFlowException extends RuntimeException {
        private final transient List<Poll> polls;

        public DeviceFlowException(String error, List<Poll> polls) {
            super(error);
            this.polls = polls;
        }

        public List<Poll> polls() {
            return polls;
        }
    }

    private final TokenEndpoint endpoint;
    private final Sleeper sleeper;
    private final LongSupplier clockSeconds;

    public DevicePoller(TokenEndpoint endpoint, Sleeper sleeper, LongSupplier clockSeconds) {
        this.endpoint = endpoint;
        this.sleeper = sleeper;
        this.clockSeconds = clockSeconds;
    }

    public Result poll(String clientId, String deviceCode, long interval, long expiresIn) throws InterruptedException {
        long deadline = clockSeconds.getAsLong() + expiresIn;
        List<Poll> polls = new ArrayList<>();
        Map<String, String> form = Map.of("grant_type", DEVICE_GRANT, "client_id", clientId, "device_code", deviceCode);
        while (true) {
            if (clockSeconds.getAsLong() + interval > deadline) {
                throw new DeviceFlowException("expired_token", polls);
            }
            sleeper.sleep(interval);
            Response r = endpoint.post(form);
            String error = r.status() == 200 ? null : (String) r.body().getOrDefault("error", "http " + r.status());
            polls.add(new Poll(interval, r.status(), error));
            if (r.status() == 200) {
                return new Result(r.body(), polls);
            }
            if ("slow_down".equals(error)) {
                interval += 5;
            } else if (!"authorization_pending".equals(error)) {
                throw new DeviceFlowException(error, polls);
            }
        }
    }
}
