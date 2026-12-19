/*
 * The shop's backends: the SQL schema and seed data (H2 or PostgreSQL), and an UnboundID in-memory LDAP
 * directory on a loopback port. User passwords come from lesson.passwords ("name:password,...") or are random.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a05.fixed;

import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import com.unboundid.ldap.sdk.LDAPConnection;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class Backends implements DisposableBean {
    public static final String BASE_DN = "ou=people,dc=shop,dc=example";

    final JdbcTemplate jdbc;
    final InMemoryDirectoryServer ldap;
    final Map<String, String> passwords = new TreeMap<>();

    public Backends(JdbcTemplate jdbc, @Value("${lesson.passwords:}") String spec) throws Exception {
        this.jdbc = jdbc;
        if (spec.isBlank()) {
            passwords.put("admin", UUID.randomUUID().toString());
            passwords.put("alice", UUID.randomUUID().toString());
        } else {
            for (String item : spec.split(",")) {
                String[] p = item.split(":", 2);
                passwords.put(p[0].strip(), p[1]);
            }
        }
        jdbc.execute("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price_eur INTEGER)");
        jdbc.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)");
        jdbc.update("INSERT INTO products VALUES (1, 'keyboard', 'hardware', 49), (2, 'monitor', 'hardware', 189), "
                + "(3, 'ide licence', 'software', 99) ON CONFLICT DO NOTHING");
        int id = 1;
        for (var e : passwords.entrySet()) {
            jdbc.update("INSERT INTO users VALUES (?, ?, ?) ON CONFLICT DO NOTHING", id++, e.getKey(), sha256(e.getValue()));
        }
        InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig("dc=shop,dc=example");
        config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("ldap", InetAddress.getLoopbackAddress(), 0, null));
        config.setSchema(null); // no schema checks: the lesson is about filters, not object classes
        ldap = new InMemoryDirectoryServer(config);
        ldap.add("dn: dc=shop,dc=example", "objectClass: domain", "dc: shop");
        ldap.add("dn: " + BASE_DN, "objectClass: organizationalUnit", "ou: people");
        for (var e : passwords.entrySet()) {
            ldap.add("dn: uid=" + e.getKey() + "," + BASE_DN, "objectClass: inetOrgPerson", "uid: " + e.getKey(),
                    "cn: " + e.getKey(), "sn: " + e.getKey(), "userPassword: " + e.getValue());
        }
        ldap.startListening();
    }

    LDAPConnection connect() throws Exception {
        return new LDAPConnection("127.0.0.1", ldap.getListenPort());
    }

    static String sha256(String text) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }

    @Override
    public void destroy() {
        ldap.shutDown(true);
    }
}
