/*
 * The test world: an internal and a public index, a lockfile, and Ed25519 keys made up per run.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a03.fixed;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

final class World {
    static final String GOOD_ACME = sha("acme-billing-utils 1.0.0, built by the internal CI");
    static final String EVIL_ACME = sha("acme-billing-utils 99.0.0, published by the attacker");
    static final String GOOD_AUTH = sha("acme-auth-client 2.1.0, built by the internal CI");
    static final String TAMPERED_AUTH = sha("acme-auth-client 2.1.0, rebuilt with a backdoor on the mirror");
    static final String REQUESTS = sha("requests 2.32.3");
    static final String TYPO = sha("reqeusts 2.32.3, the attacker's copy");

    final KeyPair publisher = generate();
    final KeyPair attacker = generate();

    private World() {}

    static World create() {
        return new World();
    }

    static Map<String, Map<String, Map<String, String>>> catalog() {
        return Map.of(
                "internal", Map.of("acme-billing-utils", Map.of("1.0.0", GOOD_ACME), "acme-auth-client", Map.of("2.1.0", TAMPERED_AUTH)),
                "pypi", Map.of("acme-billing-utils", Map.of("99.0.0", EVIL_ACME), "requests", Map.of("2.32.3", REQUESTS),
                        "reqeusts", Map.of("2.32.3", TYPO)));
    }

    static String sha(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The JSON body of POST /plugins, signed by signer (or unsigned when signer is null). */
    static String upload(String name, String version, String artifact, PrivateKey signer, String keyId) throws Exception {
        byte[] bytes = artifact.getBytes(StandardCharsets.UTF_8);
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        String sig = "null";
        if (signer != null) {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(signer);
            s.update(("{\"name\":\"" + name + "\",\"sha256\":\"" + digest + "\",\"version\":\"" + version + "\"}")
                    .getBytes(StandardCharsets.UTF_8));
            sig = "\"" + Base64.getEncoder().encodeToString(s.sign()) + "\"";
        }
        return "{\"name\":\"" + name + "\",\"version\":\"" + version + "\",\"artifact_b64\":\""
                + Base64.getEncoder().encodeToString(bytes) + "\",\"sha256\":\"" + digest + "\",\"signature_b64\":" + sig
                + ",\"key_id\":\"" + keyId + "\"}";
    }
}
