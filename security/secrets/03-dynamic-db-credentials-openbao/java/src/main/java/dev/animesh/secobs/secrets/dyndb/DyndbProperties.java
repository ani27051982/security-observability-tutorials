/*
 * Where OpenBao and Postgres are, which role to use, and how long to ask for on each renewal.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties("orders")
public record DyndbProperties(
        String baoAddr,
        String baoToken,
        @DefaultValue("orders-app") String role,
        @DefaultValue("3600") long leaseIncrement,
        @DefaultValue("jdbc:postgresql://127.0.0.1:5432/orders") String jdbcUrl) {

    @Override
    public String toString() {
        return "DyndbProperties[baoAddr=" + baoAddr + ", role=" + role + ", jdbcUrl=" + jdbcUrl + "]";
    }
}
