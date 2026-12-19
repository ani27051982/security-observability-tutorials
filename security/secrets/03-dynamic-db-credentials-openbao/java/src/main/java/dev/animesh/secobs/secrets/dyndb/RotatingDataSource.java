/*
 * A DataSource that opens every connection as the user the LeaseKeeper holds right now.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import org.springframework.jdbc.datasource.AbstractDataSource;

/**
 * No pool, so the lesson stays readable: each connection is opened with the current user. With a pool
 * (HikariCP) the same idea is: on rotation, set the new user and password on the pool and soft-evict the
 * old connections; OpenBao's revocation statement terminates any that are left.
 */
public class RotatingDataSource extends AbstractDataSource {

    private final LeaseKeeper keeper;
    private final String jdbcUrl;

    public RotatingDataSource(LeaseKeeper keeper, String jdbcUrl) {
        this.keeper = keeper;
        this.jdbcUrl = jdbcUrl;
    }

    @Override
    public Connection getConnection() throws SQLException {
        Credentials c = keeper.current();
        return DriverManager.getConnection(jdbcUrl, c.username(), c.password());
    }

    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        throw new SQLException("credentials come from OpenBao, not from the caller");
    }
}
