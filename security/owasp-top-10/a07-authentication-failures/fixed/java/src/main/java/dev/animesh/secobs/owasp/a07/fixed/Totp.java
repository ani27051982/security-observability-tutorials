// RFC 6238 time-based one-time passwords (HMAC-SHA1, 30 s steps, dynamic truncation).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a07.fixed;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class Totp {
    private Totp() {}

    public static String code(byte[] secret, long counter, int digits) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret, "HmacSHA1"));
            byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());
            int offset = h[h.length - 1] & 0x0F;
            long bin = ((h[offset] & 0x7FL) << 24) | ((h[offset + 1] & 0xFFL) << 16)
                    | ((h[offset + 2] & 0xFFL) << 8) | (h[offset + 3] & 0xFFL);
            return String.format("%0" + digits + "d", bin % (long) Math.pow(10, digits));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String at(byte[] secret, long epochSeconds) {
        return code(secret, epochSeconds / 30, 6);
    }
}
