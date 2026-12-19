// A hand-written validator with every classic mistake; the tests attack it.
// 1 trusts alg (and "none"), 2 uses any key bytes as an HMAC secret, 3 trusts kid, 4 checks no claims.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.pitfalls;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import tools.jackson.databind.json.JsonMapper;

public class NaiveValidator {
    public static final class Rejected extends Exception {
        Rejected(String msg) {
            super(msg);
        }
    }

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final KeyStores.Lookup lookup;

    public NaiveValidator(KeyStores.Lookup lookup) {
        this.lookup = lookup;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> validate(String token) throws Rejected {
        try {
            String[] s = token.split("\\.", -1);
            if (s.length != 3) {
                throw new Rejected("not three segments");
            }
            Map<String, Object> header = JSON.readValue(Base64.getUrlDecoder().decode(s[0]), Map.class);
            byte[] input = (s[0] + "." + s[1]).getBytes(StandardCharsets.US_ASCII);
            byte[] sig = Base64.getUrlDecoder().decode(s[2]);
            String alg = String.valueOf(header.get("alg"));
            if (!alg.equalsIgnoreCase("none")) {                                        // mistake 1
                byte[] key = lookup.lookup(String.valueOf(header.getOrDefault("kid", "rsa-1")));   // mistake 3
                if (alg.equals("HS256")) {                                              // mistake 2
                    Mac mac = Mac.getInstance("HmacSHA256");
                    mac.init(new SecretKeySpec(key, "HmacSHA256"));
                    if (!MessageDigest.isEqual(mac.doFinal(input), sig)) {
                        throw new Rejected("bad HMAC");
                    }
                } else if (alg.equals("RS256")) {
                    Signature v = Signature.getInstance("SHA256withRSA");
                    v.initVerify(pem(key));
                    v.update(input);
                    if (!v.verify(sig)) {
                        throw new Rejected("bad signature");
                    }
                } else {
                    throw new Rejected("unsupported alg " + alg);
                }
            }
            return JSON.readValue(Base64.getUrlDecoder().decode(s[1]), Map.class);       // mistake 4
        } catch (Rejected e) {
            throw e;
        } catch (Exception e) {
            throw new Rejected("rejected: " + e.getClass().getSimpleName());
        }
    }

    static PublicKey pem(byte[] pem) throws Exception {
        String body = new String(pem, StandardCharsets.US_ASCII).replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(body)));
    }
}
