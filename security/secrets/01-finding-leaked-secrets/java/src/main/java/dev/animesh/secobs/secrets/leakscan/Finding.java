/*
 * One gitleaks finding with the secret replaced by a hash, so it can be logged and compared safely.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.leakscan;

public record Finding(String rule, String file, int line, String commit, String fingerprint, String secretSha256) {

    /** Never print the hash either: it is an identity for one secret, not something a log needs. */
    @Override
    public String toString() {
        return rule + " " + file + ":" + line + (commit.isEmpty() ? " (HEAD)" : " @" + commit);
    }
}
