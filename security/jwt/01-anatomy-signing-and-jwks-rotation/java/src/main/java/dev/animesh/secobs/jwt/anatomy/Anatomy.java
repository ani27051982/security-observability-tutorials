// Take a compact JWS apart and build HS256 by hand: the signature covers "b64(header).b64(payload)".
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class Anatomy {
    private Anatomy() {}

    public record Parts(String headerJson, String payloadJson, byte[] signature, String signingInput) {}

    public static String b64(byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    public static byte[] unb64(String text) {
        return Base64.getUrlDecoder().decode(text);
    }

    /** Decode without verifying: for inspection only. */
    public static Parts split(String token) {
        String[] s = token.split("\\.", -1);
        if (s.length != 3) {
            throw new IllegalArgumentException("a compact JWS has 3 segments, this has " + s.length);
        }
        return new Parts(new String(unb64(s[0]), StandardCharsets.UTF_8), new String(unb64(s[1]), StandardCharsets.UTF_8),
                unb64(s[2]), s[0] + "." + s[1]);
    }

    /** HMAC-SHA256 over the ASCII signing input; the JSON strings are signed exactly as given. */
    public static String hs256ByHand(String headerJson, String payloadJson, byte[] secret) throws GeneralSecurityException {
        String input = b64(headerJson.getBytes(StandardCharsets.UTF_8)) + "." + b64(payloadJson.getBytes(StandardCharsets.UTF_8));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        return input + "." + b64(mac.doFinal(input.getBytes(StandardCharsets.US_ASCII)));
    }
}
