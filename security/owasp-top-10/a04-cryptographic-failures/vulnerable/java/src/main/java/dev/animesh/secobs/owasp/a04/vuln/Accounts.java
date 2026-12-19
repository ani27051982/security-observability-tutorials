/*
 * The vulnerable account service: every primitive is real, every choice is wrong.
 * MD5 without salt, AES/ECB with a key compiled into the jar, tokens from java.util.Random (a 48-bit LCG).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a04.vuln;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class Accounts {
    static final byte[] SECRET_KEY = "dev-only-key-16b".getBytes(StandardCharsets.US_ASCII); // BUG: in the jar
    public static final String VICTIM = "victim@shop.example";

    final Map<String, String[]> users = new ConcurrentHashMap<>(); // email -> {hash, role}
    final Map<String, String> resets = new ConcurrentHashMap<>();
    final List<Map<String, String>> outbox = new CopyOnWriteArrayList<>();
    final Random rng = new Random(); // BUG: predictable from two outputs

    public Accounts(@Value("${lesson.victim-password:}") String victimPassword) throws Exception {
        users.put(VICTIM, new String[] {md5(victimPassword.isBlank() ? UUID.randomUUID().toString() : victimPassword), "user"});
    }

    static String md5(String password) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(password.getBytes(StandardCharsets.UTF_8))); // BUG
    }

    static String encryptProfile(String email, String role) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); // BUG: ECB
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(SECRET_KEY, "AES"));
        byte[] body = ("email=" + email + "&uid=10&role=" + role).getBytes(StandardCharsets.UTF_8);
        return Base64.getUrlEncoder().encodeToString(c.doFinal(body));
    }

    static Map<String, String> decryptProfile(String token) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(SECRET_KEY, "AES"));
        Map<String, String> out = new LinkedHashMap<>();
        for (String part : new String(c.doFinal(Base64.getUrlDecoder().decode(token)), StandardCharsets.UTF_8).split("&")) {
            String[] kv = part.split("=", 2);
            out.put(kv[0], kv[1]);
        }
        return out;
    }

    String newToken() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            sb.append(String.format("%08x", rng.nextInt()));
        }
        return sb.toString();
    }
}
