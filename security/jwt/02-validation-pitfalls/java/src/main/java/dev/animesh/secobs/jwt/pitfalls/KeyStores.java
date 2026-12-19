// Where the key for a kid comes from: two naive stores (path traversal, SQL injection) and a safe one.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.pitfalls;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.regex.Pattern;

public final class KeyStores {
    public interface Lookup {
        byte[] lookup(String kid) throws Exception;
    }

    public static final Pattern KID = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");

    private KeyStores() {}

    /** NAIVE: keysDir/kid. kid = "../public/robots.txt" reads a public file. */
    public static Lookup files(Path keysDir) {
        return kid -> Files.readAllBytes(keysDir.resolve(kid));
    }

    /** NAIVE: kid concatenated into SQL. kid = "nope' UNION SELECT 'attacker-key" returns a chosen key. */
    public static Lookup sql(Connection db) {
        return kid -> {
            try (Statement st = db.createStatement();
                 ResultSet rs = st.executeQuery("SELECT material FROM jwt_keys WHERE kid = '" + kid + "'")) {
                if (!rs.next()) {
                    throw new IOException("no key " + kid);
                }
                return rs.getString(1).getBytes(StandardCharsets.UTF_8);
            }
        };
    }

    /** FIXED: validate the kid's shape, then a parameterised query. */
    public static Lookup safeSql(Connection db) {
        return kid -> {
            if (!KID.matcher(kid).matches()) {
                throw new IOException("malformed kid");
            }
            try (PreparedStatement ps = db.prepareStatement("SELECT material FROM jwt_keys WHERE kid = ?")) {
                ps.setString(1, kid);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        throw new IOException("no key " + kid);
                    }
                    return rs.getString(1).getBytes(StandardCharsets.UTF_8);
                }
            }
        };
    }

    static void createTable(Connection db, String publicPem) throws SQLException {
        try (Statement st = db.createStatement()) {
            st.execute("CREATE TABLE jwt_keys (kid VARCHAR(200) PRIMARY KEY, material VARCHAR(4000) NOT NULL)");
        }
        try (PreparedStatement ps = db.prepareStatement("INSERT INTO jwt_keys VALUES ('rsa-1', ?)")) {
            ps.setString(1, publicPem);
            ps.executeUpdate();
        }
    }
}
