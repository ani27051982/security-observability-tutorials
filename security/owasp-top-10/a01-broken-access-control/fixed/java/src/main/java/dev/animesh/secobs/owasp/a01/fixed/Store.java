/*
 * In-memory users, invoices and a documents folder shared by the vulnerable and fixed lessons.
 * Users come from lesson.users ("name:password:ROLE,..."); without it every password is random.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a01.fixed;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class Store {
    public record Invoice(int id, String owner, int amount_eur, String iban) {}

    /** A user as a JavaBean, so Spring's DataBinder can write any property onto it. */
    public static class User {
        private final String name;
        private final String passwordHash;
        private String role;
        private String displayName;

        User(String name, String passwordHash, String role) {
            this.name = name;
            this.passwordHash = passwordHash;
            this.role = role;
            this.displayName = Character.toUpperCase(name.charAt(0)) + name.substring(1);
        }

        public String getName() { return name; }
        public String getPasswordHash() { return passwordHash; }
        public String getRole() { return role; }
        public void setRole(String role) { this.role = role; }
        public String getDisplayName() { return displayName; }
        public void setDisplayName(String displayName) { this.displayName = displayName; }

        public Map<String, String> view() {
            return Map.of("name", name, "role", role.toLowerCase(), "display_name", displayName);
        }
    }

    public static final PasswordEncoder ENCODER = PasswordEncoderFactories.createDelegatingPasswordEncoder();

    final Map<Integer, Invoice> invoices = new ConcurrentHashMap<>(Map.of(
            1001, new Invoice(1001, "alice", 120, "DE00 DEMO 0000 0000 0001"),
            1002, new Invoice(1002, "bob", 9800, "DE00 DEMO 0000 0000 0002"),
            1003, new Invoice(1003, "alice", 45, "DE00 DEMO 0000 0000 0001"),
            1004, new Invoice(1004, "carol", 310, "DE00 DEMO 0000 0000 0003")));
    final Map<String, User> users = new ConcurrentHashMap<>();
    final Path docs;

    public Store(@Value("${lesson.users:}") String spec, @Value("${lesson.docs-dir:}") String docsDir)
            throws IOException {
        if (spec.isBlank()) {
            byte[] random = new byte[16];
            for (String nr : new String[] {"alice:USER", "bob:USER", "carol:USER", "admin:ADMIN"}) {
                new SecureRandom().nextBytes(random);
                String[] p = nr.split(":");
                users.put(p[0], new User(p[0], ENCODER.encode(HexFormat.of().formatHex(random)), p[1]));
            }
        } else {
            for (String item : spec.split(",")) {
                String[] p = item.trim().split(":");
                users.put(p[0], new User(p[0], ENCODER.encode(p[1]), p[2].toUpperCase()));
            }
        }
        docs = docsDir.isBlank() ? Files.createTempDirectory("owasp-a01-docs") : Path.of(docsDir);
        Path welcome = docs.resolve("welcome.txt");
        if (!Files.exists(welcome)) {
            Files.writeString(welcome, "Welcome to the invoices portal. Public help text.\n");
        }
    }
}
