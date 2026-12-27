// Metadata theft, blocklist bypasses, redirects and the guarded resolver. Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ssrf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.hc.client5.http.DnsResolver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class SsrfTest {
    static LabServers lab;
    static SsrfGuard.Policy policy;
    static DnsResolver resolver;
    static String cdn;

    @BeforeAll
    static void start() throws Exception {
        lab = new LabServers();
        List<SsrfGuard.Cidr> nets = List.of(SsrfGuard.Cidr.parse("127.0.0.2/32"));
        policy = new SsrfGuard.Policy(Set.of("cdn.lab.test"), Set.of(80, 443, lab.cdnPort()), nets, 3, 64 * 1024);
        resolver = SsrfGuard.guardedResolver(Map.of("cdn.lab.test", "127.0.0.2"), nets, SsrfGuard::system);
        cdn = "http://cdn.lab.test:" + lab.cdnPort();
    }

    @AfterAll
    static void stop() {
        lab.close();
    }

    static String body(Fetchers.Result r) {
        return new String(r.body());
    }

    @Test
    void vulnerableStealsTheMetadataCredentials() throws Exception {
        assertThat(body(Fetchers.vulnerable(lab.metaUrl()))).contains("LAB-FAKE-ACCESS-KEY");
    }

    @Test
    void naiveBlocksTheObviousButNotTheRest() throws Exception {
        assertThatThrownBy(() -> Fetchers.naive(lab.metaUrl())).isInstanceOf(SsrfGuard.Blocked.class);
        String mapped = lab.metaUrl().replace("127.0.0.1", "[::ffff:127.0.0.1]");
        assertThat(body(Fetchers.naive(mapped))).contains("LAB-FAKE-ACCESS-KEY");
        Fetchers.Result viaRedirect = Fetchers.naive("http://127.0.0.2:" + lab.cdnPort() + "/redirect");
        assertThat(body(viaRedirect)).contains("LAB-FAKE-ACCESS-KEY");
        assertThat(viaRedirect.hops()).hasSize(2);
        assertThatThrownBy(() -> SsrfGuard.checkUrl(mapped, policy)).hasMessageContaining("allow-list");
    }

    @Test
    void fixedFetchesTheAllowedHostAndRevalidatesRedirects() throws Exception {
        assertThat(body(Fetchers.fixed(cdn + "/logo.txt", policy, resolver))).isEqualTo("public logo bytes");
        assertThat(Fetchers.fixed(cdn + "/hop", policy, resolver).hops()).hasSize(2);
        assertThatThrownBy(() -> Fetchers.fixed(cdn + "/redirect", policy, resolver)).hasMessageContaining("'127.0.0.1' not on the allow-list");
        assertThatThrownBy(() -> Fetchers.fixed(cdn + "/loop", policy, resolver)).hasMessageContaining("redirects");
        assertThatThrownBy(() -> Fetchers.fixed(cdn + "/big", policy, resolver)).hasMessageContaining("larger than");
    }

    @Test
    void theTimeLimitCoversTheWholeReply() {
        long start = System.nanoTime();
        assertThatThrownBy(() -> Fetchers.fixed(cdn + "/drip", policy, resolver)).isInstanceOf(IOException.class);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(20));
    }

    @Test
    void nothingIsSentWhenTheLimitPassedDuringTheNameLookup() {
        DnsResolver slow = SsrfGuard.guardedResolver(Map.of(), policy.labPublic(), host -> {
            try {
                Thread.sleep(4_000);        // a lookup cannot be interrupted, so the limit has to hold after it
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new InetAddress[] {InetAddress.getByName("127.0.0.2")};
        });
        assertThatThrownBy(() -> Fetchers.fixed(cdn + "/counted", policy, slow)).isInstanceOf(IOException.class);
        assertThat(lab.counted).hasValue(0);
    }

    @Test
    void aRedirectWithoutLocationAndAnEmptyReplyAreOrdinaryAnswers() throws Exception {
        Fetchers.Result choices = Fetchers.fixed(cdn + "/choices", policy, resolver);
        assertThat(choices.status()).isEqualTo(300);
        assertThat(body(choices)).isEqualTo("pick one yourself");
        assertThat(Fetchers.fixed(cdn + "/empty", policy, resolver).status()).isEqualTo(204);
    }

    @Test
    void malformedAndMissingUrlsAreBlockedNotErrors() {
        assertThatThrownBy(() -> Fetchers.fixed("http://[::1", policy, resolver)).isInstanceOf(SsrfGuard.Blocked.class);
        assertThatThrownBy(() -> Fetchers.fixed(null, policy, resolver)).isInstanceOf(SsrfGuard.Blocked.class);
    }

    @ParameterizedTest
    @CsvSource({"file:///etc/passwd,scheme", "http://cdn.lab.test@169.254.169.254/,user info", "http://169.254.169.254/,allow-list",
        "http://cdn.lab.test:22/,port 22", "'http://a b/',malformed"})
    void urlRules(String url, String reason) {
        assertThatThrownBy(() -> SsrfGuard.checkUrl(url, policy)).hasMessageContaining(reason);
    }

    @Test
    void trailingDotAndCaseDoNotBypassTheAllowList() throws Exception {
        assertThat(SsrfGuard.checkUrl("HTTP://CDN.LAB.TEST.:" + lab.cdnPort() + "/", policy).getHost()).isEqualTo("CDN.LAB.TEST.");
    }

    @ParameterizedTest
    @CsvSource({"127.0.0.1,loopback", "169.254.169.254,link-local", "10.0.0.5,private", "100.64.0.1,not globally",
        "::ffff:127.0.0.1,loopback", "fd00::1,not globally", "0.0.0.0,unspecified",
        // IPv6 spellings that carry 127.0.0.1 inside: NAT64 (two prefixes), 6to4, Teredo, IPv4-compatible
        "64:ff9b::7f00:1,not globally", "64:ff9b:1::7f00:1,not globally", "2002:7f00:1::,not globally", "2001::7f00:1,not globally",
        "::7f00:1,not globally", "100::1,not globally", "100:0:0:1::1,not globally", "192.88.99.2,not globally", "3fff::1,not globally", "5f00::1,not globally", "fec0::1,private"})
    void nonPublicAddresses(String ip, String reason) throws Exception {
        assertThat(SsrfGuard.addressProblem(InetAddress.getByName(ip), List.of())).contains(reason);
    }

    @Test
    void publicAddressesPassAndRoundRobinWithOneBadRecordFails() throws Exception {
        assertThat(SsrfGuard.addressProblem(InetAddress.getByName("93.184.215.14"), List.of())).isNull();
        DnsResolver mixed = SsrfGuard.guardedResolver(Map.of(), List.of(),
                host -> new InetAddress[] {InetAddress.getByName("93.184.215.14"), InetAddress.getByName("10.0.0.5")});
        assertThatThrownBy(() -> mixed.resolve("cdn.example.com")).hasMessageContaining("private");
        DnsResolver empty = SsrfGuard.guardedResolver(Map.of(), List.of(), host -> new InetAddress[0]);
        assertThatThrownBy(() -> empty.resolve("x")).hasMessageContaining("no address");
        assertThat(mixed.resolveCanonicalHostname("x")).isEqualTo("x");
        assertThat(SsrfGuard.Cidr.parse("10.0.0.0/8").contains(InetAddress.getByName("::1"))).isFalse();
        assertThatThrownBy(() -> SsrfGuard.Cidr.parse("not an ip/8")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theResolverBlocksANameThatPointsInside() {
        DnsResolver evil = SsrfGuard.guardedResolver(Map.of("cdn.lab.test", "127.0.0.1"), List.of(), SsrfGuard::system);
        assertThatThrownBy(() -> Fetchers.fixed(cdn + "/logo.txt", policy, evil)).hasMessageContaining("loopback");
    }
}
