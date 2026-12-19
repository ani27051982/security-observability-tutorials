/*
 * One issued database user: the password never appears in toString().
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

public record Credentials(String username, String password, String leaseId, long ttlSeconds, long obtainedAtMillis) {

    public long expiresAtMillis() {
        return obtainedAtMillis + ttlSeconds * 1000;
    }

    @Override
    public String toString() {
        return "Credentials[username=" + username + ", leaseId=" + leaseId + ", ttl=" + ttlSeconds + "s]";
    }
}
