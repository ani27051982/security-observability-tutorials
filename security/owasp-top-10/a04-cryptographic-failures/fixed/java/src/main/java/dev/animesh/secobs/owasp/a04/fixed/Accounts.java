/*
 * The fixed account service: bcrypt (cost 12) for passwords, AES-256-GCM with a random 96-bit nonce and
 * associated data for the profile token, the key from configuration (no start without it), SecureRandom tokens
 * stored as SHA-256 digests.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a04.fixed;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

@Component
public class Accounts {
    public static final String VICTIM = "victim@shop.example";
    static final byte[] AAD = "profile-v1".getBytes(StandardCharsets.US_ASCII);
    static final BCryptPasswordEncoder BCRYPT = new BCryptPasswordEncoder(12);
    static final SecureRandom RANDOM = new SecureRandom();
    static final JsonMapper JSON = JsonMapper.builder().build();

    final Map<String, String[]> users = new ConcurrentHashMap<>();
    final Map<String, String> resets = new ConcurrentHashMap<>();
    final List<Map<String, String>> outbox = new CopyOnWriteArrayList<>();
    final SecretKeySpec key;

    public Accounts(@Value("${lesson.profile-key:}") String profileKey, @Value("${lesson.victim-password:}") String victimPassword) {
        this.key = new SecretKeySpec(loadKey(profileKey), "AES");
        users.put(VICTIM, new String[] {BCRYPT.encode(victimPassword.isBlank() ? token() : victimPassword), "user"});
    }

    static byte[] loadKey(String base64) {
        if (base64 == null || base64.isBlank()) {
            throw new IllegalStateException("lesson.profile-key is not set (base64 of 32 random bytes)");
        }
        byte[] key;
        try {
            key = Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("lesson.profile-key is not base64");
        }
        if (key.length != 32) {
            throw new IllegalStateException("lesson.profile-key must be 32 bytes");
        }
        return key;
    }

    static String token() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** bcrypt reads at most 72 bytes, and Spring's encoder throws for more; the caller has to say so before it hashes. */
    static boolean fitsBcrypt(String password) {
        return password.getBytes(StandardCharsets.UTF_8).length <= 72;
    }

    static String digest(String token) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
    }

    String encryptProfile(String email, String role) throws Exception {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        c.updateAAD(AAD);
        byte[] ct = c.doFinal(JSON.writeValueAsBytes(Map.of("email", email, "uid", 10, "role", role)));
        return Base64.getUrlEncoder().encodeToString(ByteBuffer.allocate(12 + ct.length).put(nonce).put(ct).array());
    }

    @SuppressWarnings("unchecked")
    Map<String, Object> decryptProfile(String token) throws Exception {
        byte[] raw = Base64.getUrlDecoder().decode(token);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, raw, 0, 12));
        c.updateAAD(AAD);
        return JSON.readValue(c.doFinal(raw, 12, raw.length - 12), Map.class); // AEADBadTagException on any change
    }
}
