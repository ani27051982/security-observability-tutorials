// The three fetchers behind POST /{vulnerable,naive,fixed}/preview.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ssrf;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.io.CloseMode;
import org.apache.hc.core5.util.Timeout;

public final class Fetchers {
    public record Result(int status, byte[] body, List<String> hops) {}

    static final Set<String> NAIVE_BLOCKLIST = Set.of("localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254",
            "metadata.google.internal", "[::1]");

    static final long TOTAL_SECONDS = 3;
    private static final ScheduledExecutorService ALARM = Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon().factory());

    private Fetchers() {}

    /** VULNERABLE: any host, any port, every redirect followed. */
    public static Result vulnerable(String url) throws IOException, InterruptedException {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS)
                .connectTimeout(Duration.ofSeconds(3)).build();
        HttpResponse<byte[]> r = client.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(3)).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        List<String> hops = new ArrayList<>();
        r.previousResponse().ifPresent(p -> hops.add(p.uri().toString()));
        hops.add(r.uri().toString());
        return new Result(r.statusCode(), r.body(), hops);
    }

    /** NAIVE: a string blocklist on the host as typed, then the vulnerable fetch. */
    public static Result naive(String url) throws Exception {
        String host = String.valueOf(URI.create(url).getHost()).toLowerCase(Locale.ROOT);
        if (NAIVE_BLOCKLIST.contains(host) || host.startsWith("10.") || host.startsWith("192.168.")) {
            throw new SsrfGuard.Blocked("host " + host + " is blocked");
        }
        return vulnerable(url);
    }

    /** FIXED: URL rules per hop, the guarded resolver at connect time, manual redirects, a size cap, one time limit. */
    public static Result fixed(String url, SsrfGuard.Policy policy, DnsResolver resolver) throws Exception {
        ConnectionConfig timeouts = ConnectionConfig.custom().setConnectTimeout(Timeout.ofSeconds(3))
                .setSocketTimeout(Timeout.ofSeconds(3)).build();
        List<String> hops = new ArrayList<>();
        ScheduledFuture<?> alarm = null;
        try (CloseableHttpClient client = HttpClients.custom().disableRedirectHandling()
                .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create().setDnsResolver(resolver)
                        .setDefaultConnectionConfig(timeouts).build()).build()) {
            // Socket timeouts restart with every byte. This alarm does not. Closing the client ends open connections;
            // cancelling the request stops one that is still being set up (a name lookup cannot be interrupted).
            AtomicBoolean late = new AtomicBoolean();
            AtomicReference<HttpGet> running = new AtomicReference<>();
            alarm = ALARM.schedule(() -> {
                late.set(true);
                HttpGet get = running.get();
                if (get != null) {
                    get.cancel();
                }
                client.close(CloseMode.IMMEDIATE);
            }, TOTAL_SECONDS, TimeUnit.SECONDS);
            String current = url;
            for (int i = 0; i <= policy.maxRedirects(); i++) {
                URI target = SsrfGuard.checkUrl(current, policy);
                hops.add(target.getHost());
                HttpGet get = new HttpGet(target);
                running.set(get);
                if (late.get()) {
                    throw new IOException("not finished after " + TOTAL_SECONDS + " s");
                }
                AtomicReference<String> next = new AtomicReference<>();
                Result r;
                try {
                    r = client.execute(get, resp -> {
                        Header location = resp.getFirstHeader("Location");
                        if (resp.getCode() >= 300 && resp.getCode() < 400 && location != null) {
                            next.set(location.getValue());
                            return null;
                        }
                        HttpEntity body = resp.getEntity();      // none in a 204 or 304
                        return new Result(resp.getCode(), body == null ? new byte[0] : read(body.getContent(), policy.maxBytes()), hops);
                    });
                } catch (java.net.UnknownHostException e) {
                    throw new SsrfGuard.Blocked(e.getMessage().replaceFirst("^blocked: ", ""));
                } catch (IllegalStateException e) {              // the alarm took the connection or the pool away
                    throw new IOException("not finished after " + TOTAL_SECONDS + " s", e);
                }
                if (next.get() != null) {
                    current = target.resolve(next.get()).toString();
                    continue;
                }
                return r;
            }
        } finally {
            if (alarm != null) {
                alarm.cancel(false);
            }
        }
        throw new SsrfGuard.Blocked("more than " + policy.maxRedirects() + " redirects");
    }

    static byte[] read(InputStream in, int max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
            if (out.size() > max) {
                throw new IOException("response larger than " + max + " bytes");
            }
        }
        return out.toByteArray();
    }
}
