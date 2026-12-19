// Preferences as JSON plus an HMAC-SHA256 tag: "<payload>.<tag>", both base64url. The tag is checked
// before a single byte of the payload is parsed, and JSON can only produce maps, lists, strings and numbers.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.fixed;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@Component
public class SignedCookies {
    static final int MAX_COOKIE = 4096;
    private static final Base64.Encoder ENC = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DEC = Base64.getUrlDecoder();
    private final JsonMapper json = JsonMapper.builder().build();
    private final byte[] key;

    public SignedCookies() {
        this(random32());
    }

    SignedCookies(byte[] key) {
        this.key = key.clone();
    }

    private static byte[] random32() {
        byte[] k = new byte[32];
        new SecureRandom().nextBytes(k);
        return k;
    }

    /** Signs raw payload bytes; the tests use it to build cookies the server must still reject. */
    String signRaw(byte[] payload) {
        return ENC.encodeToString(payload) + "." + ENC.encodeToString(hmac(key, payload));
    }

    static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public String sign(Object prefs) {
        return signRaw(json.writeValueAsBytes(prefs));
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> verify(String cookie) {
        String[] parts = cookie.split("\\.", -1);
        if (cookie.length() > MAX_COOKIE || parts.length != 2) throw new IllegalArgumentException("malformed");
        try {
            byte[] payload = DEC.decode(parts[0]);
            if (!MessageDigest.isEqual(DEC.decode(parts[1]), hmac(key, payload))) throw new IllegalArgumentException("bad signature");
            Object value = json.readValue(payload, Object.class);
            if (!(value instanceof Map)) throw new IllegalArgumentException("not an object");
            return (Map<String, Object>) value;
        } catch (JacksonException e) {
            throw new IllegalArgumentException("not JSON");
        }
    }
}
