// A plugin updater that verifies an Ed25519 signature with a pinned public key, then the hash, then the version.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.fixed;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.HexFormat;

public final class Updater {
    public record Manifest(String name, int version, String sha256, String signature) {
        /** The bytes that are signed: fixed field order, no whitespace. */
        byte[] canonical() {
            return ("{\"name\":\"" + name + "\",\"sha256\":\"" + sha256 + "\",\"version\":" + version + "}").getBytes(StandardCharsets.UTF_8);
        }
    }

    public static final class Rejected extends Exception {
        Rejected(String message) {
            super(message);
        }
    }

    private final PublicKey trusted;

    public Updater(PublicKey trusted) {
        this.trusted = trusted;
    }

    /** What the release pipeline does, with the private key in a KMS or HSM. */
    public static Manifest sign(PrivateKey key, String name, int version, String sha256) throws GeneralSecurityException {
        Manifest unsigned = new Manifest(name, version, sha256, "");
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(key);
        s.update(unsigned.canonical());
        return new Manifest(name, version, sha256, HexFormat.of().formatHex(s.sign()));
    }

    public static String sha256(byte[] data) throws GeneralSecurityException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    public Path apply(Manifest m, byte[] artifact, Path dir, int installedVersion) throws Rejected, IOException, GeneralSecurityException {
        Signature s = Signature.getInstance("Ed25519");
        s.initVerify(trusted);
        s.update(m.canonical());
        boolean valid;
        try {
            valid = s.verify(HexFormat.of().parseHex(m.signature()));
        } catch (IllegalArgumentException | java.security.SignatureException e) {
            valid = false;
        }
        if (!valid) throw new Rejected("manifest signature invalid");
        if (!sha256(artifact).equals(m.sha256())) throw new Rejected("artifact does not match the signed manifest");
        if (m.version() <= installedVersion) throw new Rejected("version " + m.version() + " is not newer than " + installedVersion);
        if (!m.name().matches("[a-z][a-z0-9-]{0,40}")) throw new Rejected("bad plugin name");
        return Files.write(dir.resolve(m.name() + "-" + m.version() + ".jar"), artifact);
    }
}
