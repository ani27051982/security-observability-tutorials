// The SSRF guard: URL rules (scheme, user info, host allow-list, port) and an address check that
// runs inside the HTTP client's DNS resolver, so the addresses checked are the addresses used.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ssrf;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.apache.hc.client5.http.DnsResolver;

public final class SsrfGuard {
    public static final class Blocked extends Exception {
        public Blocked(String msg) {
            super(msg);
        }
    }

    /** An IPv4 or IPv6 network in CIDR notation. */
    public record Cidr(byte[] base, int bits) {
        public static Cidr parse(String text) {
            String[] p = text.split("/");
            try {
                byte[] b = InetAddress.getByName(p[0]).getAddress();
                return new Cidr(b, p.length > 1 ? Integer.parseInt(p[1]) : b.length * 8);
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException(text, e);
            }
        }

        public boolean contains(InetAddress ip) {
            byte[] a = ip.getAddress();
            if (a.length != base.length) {
                return false;
            }
            for (int i = 0; i < bits; i++) {
                int mask = 0x80 >> (i % 8);
                if ((a[i / 8] & mask) != (base[i / 8] & mask)) {
                    return false;
                }
            }
            return true;
        }
    }

    public record Policy(Set<String> allowedHosts, Set<Integer> allowedPorts, List<Cidr> labPublic, int maxRedirects, int maxBytes) {}

    // From the IANA special-purpose registries. ::/8 holds IPv4-compatible addresses and both NAT64 prefixes,
    // 2002::/16 is 6to4, 2001::/23 includes Teredo: all of them can carry an internal IPv4 address.
    static final List<Cidr> NOT_GLOBAL = List.of("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
            "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/8", "100::/64", "100:0:0:1::/64",
            "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7").stream()
            .map(Cidr::parse).toList();

    private SsrfGuard() {}

    /** Null when the address is public; otherwise the reason. IPv4-mapped IPv6 arrives as IPv4 already. */
    public static String addressProblem(InetAddress ip, List<Cidr> labPublic) {
        if (labPublic.stream().anyMatch(c -> c.contains(ip))) {
            return null;
        }
        if (ip.isLoopbackAddress()) {
            return ip.getHostAddress() + " is loopback";
        }
        if (ip.isLinkLocalAddress()) {
            return ip.getHostAddress() + " is link-local";
        }
        if (ip.isSiteLocalAddress()) {
            return ip.getHostAddress() + " is private";
        }
        if (ip.isAnyLocalAddress() || ip.isMulticastAddress()) {
            return ip.getHostAddress() + " is unspecified or multicast";
        }
        if (NOT_GLOBAL.stream().anyMatch(c -> c.contains(ip))) {
            return ip.getHostAddress() + " is not globally routable";
        }
        return null;
    }

    /** URL rules that need no DNS: returns the URI to request. */
    public static URI checkUrl(String url, Policy policy) throws Blocked {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new Blocked("malformed URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new Blocked("scheme '" + scheme + "' not allowed");
        }
        if (uri.getRawUserInfo() != null) {
            throw new Blocked("user info in URL not allowed");
        }
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
        if (!policy.allowedHosts().contains(host)) {
            throw new Blocked("host '" + host + "' not on the allow-list");
        }
        int port = uri.getPort() == -1 ? (scheme.equals("https") ? 443 : 80) : uri.getPort();
        if (!policy.allowedPorts().contains(port)) {
            throw new Blocked("port " + port + " not allowed");
        }
        return uri;
    }

    /** A DnsResolver that refuses names resolving to any non-public address (round-robin included). */
    public static DnsResolver guardedResolver(Map<String, String> labHosts, List<Cidr> labPublic, Resolver delegate) {
        return new DnsResolver() {
            @Override
            public InetAddress[] resolve(String name) throws UnknownHostException {
                String host = name.toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
                InetAddress[] all = labHosts.containsKey(host) ? new InetAddress[] {InetAddress.getByName(labHosts.get(host))}
                        : delegate.resolve(host);
                if (all.length == 0) {
                    throw new UnknownHostException("no address for " + host);
                }
                for (InetAddress ip : all) {
                    String problem = addressProblem(ip, labPublic);
                    if (problem != null) {
                        throw new UnknownHostException("blocked: " + host + " resolves to a non-public address: " + problem);
                    }
                }
                return all;
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };
    }

    @FunctionalInterface
    public interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    public static InetAddress[] system(String host) throws UnknownHostException {
        return InetAddress.getAllByName(host);
    }

}
