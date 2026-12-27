// The client address: leftmost X-Forwarded-For (attacker-controlled) versus the entry appended by
// the nearest trusted proxy. Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ratelimit;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class ClientIp {
    private static final String IPV4 = "((25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(?!$)|$)){4}";

    private ClientIp() {}

    /** VULNERABLE: whatever the client wrote first. */
    public static String leftmostXff(String peer, String xff) {
        return xff == null || xff.isBlank() ? peer : xff.split(",")[0].trim();
    }

    /** Parse an IP literal without ever doing a DNS lookup (a header value is not a host name). */
    static byte[] literal(String ip) throws java.net.UnknownHostException {
        // Four numbers up to 255, or something with a colon that starts like an IPv6 address: Java looks anything
        // else up in DNS ("cafe.be", "999.1.1.1", ".1:2").
        if (!ip.matches(IPV4) && !(ip.contains(":") && ip.matches("[0-9a-fA-F:][0-9a-fA-F:.]*"))) {
            throw new IllegalArgumentException("not an IP literal: " + ip);
        }
        return InetAddress.getByName(ip).getAddress();
    }

    static boolean inCidr(String ip, String cidr) {
        try {
            String[] p = cidr.split("/");
            byte[] a = literal(ip);
            byte[] b = literal(p[0]);
            int bits = Integer.parseInt(p[1]);
            if (a.length != b.length) {
                return false;
            }
            for (int i = 0; i < bits; i++) {
                int m = 0x80 >> (i % 8);
                if ((a[i / 8] & m) != (b[i / 8] & m)) {
                    return false;
                }
            }
            return true;
        } catch (IllegalArgumentException | java.net.UnknownHostException e) {
            return false;
        }
    }

    static boolean trusted(String ip, List<String> proxies) {
        return proxies.stream().anyMatch(c -> inCidr(ip, c));
    }

    /** FIXED: the entry the nearest trusted proxy appended, walking past `hops` proxies; else the peer. */
    public static String trustedClientIp(String peer, String xff, List<String> proxies, int hops) {
        if (!trusted(peer, proxies) || xff == null || xff.isBlank()) {
            return peer;
        }
        List<String> chain = new ArrayList<>(Arrays.stream(xff.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList());
        for (int i = 0; i < hops - 1; i++) {
            if (!chain.isEmpty() && trusted(chain.get(chain.size() - 1), proxies)) {
                chain.remove(chain.size() - 1);
            }
        }
        return chain.isEmpty() || network(chain.get(chain.size() - 1)) == null ? peer : chain.get(chain.size() - 1);
    }

    /** The bucket key: an IPv6 customer usually owns a whole /64 (2^64 addresses), so the network is the key. */
    public static String limitKey(String ip) {
        String net = network(ip);
        return net == null ? ip : net;
    }

    /** The address itself for IPv4, the /64 for IPv6, null for anything that is not an address. */
    private static String network(String ip) {
        try {
            byte[] a = literal(ip);     // an IPv4-mapped IPv6 address comes back as IPv4
            if (a.length == 4) {
                return InetAddress.getByAddress(a).getHostAddress();
            }
            return InetAddress.getByAddress(Arrays.copyOf(Arrays.copyOf(a, 8), 16)).getHostAddress() + "/64";
        } catch (IllegalArgumentException | java.net.UnknownHostException e) {
            return null;
        }
    }
}
