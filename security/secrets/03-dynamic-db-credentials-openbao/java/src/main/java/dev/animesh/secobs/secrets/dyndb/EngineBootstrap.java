/*
 * The one-time OpenBao setup, the same as the Python bootstrap: engine, connection, role, root rotation.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import java.util.List;
import java.util.Map;

public final class EngineBootstrap {

    public static final List<String> CREATION = List.of(
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
            "GRANT SELECT, INSERT ON orders TO \"{{name}}\";",
            "GRANT USAGE ON SEQUENCE orders_id_seq TO \"{{name}}\";");
    public static final List<String> REVOCATION = List.of(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';",
            "REVOKE ALL ON orders FROM \"{{name}}\";",
            "REVOKE ALL ON SEQUENCE orders_id_seq FROM \"{{name}}\";",
            "DROP ROLE IF EXISTS \"{{name}}\";");

    private EngineBootstrap() {
    }

    public static void configure(OpenBaoClient bao, String dbUrl, String adminUser, String adminPassword,
            String defaultTtl, String maxTtl) {
        bao.write("sys/mounts/database", Map.of("type", "database"));
        bao.write("database/config/orders-db", Map.of("plugin_name", "postgresql-database-plugin",
                "allowed_roles", List.of("orders-app"), "connection_url", dbUrl, "username", adminUser,
                "password", adminPassword));
        bao.write("database/roles/orders-app", Map.of("db_name", "orders-db", "creation_statements", CREATION,
                "revocation_statements", REVOCATION, "default_ttl", defaultTtl, "max_ttl", maxTtl));
        bao.write("database/rotate-root/orders-db", Map.of());
    }
}
