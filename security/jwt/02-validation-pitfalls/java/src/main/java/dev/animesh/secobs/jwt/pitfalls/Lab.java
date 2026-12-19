// The lab: an RSA key pair, keys/ next to public/, an H2 key table, the three validators.
// Everything is generated at start-up; nothing secret lives in the repository.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.pitfalls;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;
import java.util.function.LongSupplier;

public class Lab {
    public static final String ISSUER = "https://issuer.lab.test";
    public static final String AUDIENCE = "orders-api";
    public static final byte[] ROBOTS = "User-agent: *\nDisallow:\n".getBytes(StandardCharsets.US_ASCII);

    final RSAKey rsa;
    final String publicPem;
    final Path root;
    final Connection db;
    final LongSupplier clock;
    final NaiveValidator naiveSql;
    final NaiveValidator naiveFiles;
    final StrictValidator strict;

    public Lab(LongSupplier clock) throws Exception {
        this.clock = clock;
        rsa = new RSAKeyGenerator(2048).keyID("rsa-1").algorithm(JWSAlgorithm.RS256).generate();
        publicPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(rsa.toPublicKey().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        root = Files.createTempDirectory("jwt-pitfalls-");
        Files.createDirectories(root.resolve("keys"));
        Files.createDirectories(root.resolve("public"));
        Files.writeString(root.resolve("keys/rsa-1"), publicPem);
        Files.write(root.resolve("public/robots.txt"), ROBOTS);
        db = DriverManager.getConnection("jdbc:h2:mem:keys-" + UUID.randomUUID());
        KeyStores.createTable(db, publicPem);
        naiveSql = new NaiveValidator(KeyStores.sql(db));
        naiveFiles = new NaiveValidator(KeyStores.files(root.resolve("keys")));
        strict = new StrictValidator(rsa.toPublicJWK(), ISSUER, AUDIENCE, 30, 3600, clock);
    }

    /** A legitimately signed RS256 token; skew moves the issuer's clock, extra adds or (null) removes claims. */
    public String issue(String sub, long ttl, String aud, String iss, long skew, Map<String, Object> extra) throws JOSEException {
        long now = clock.getAsLong() + skew;
        JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(iss).audience(aud).subject(sub)
                .issueTime(new Date(now * 1000)).expirationTime(new Date((now + ttl) * 1000));
        extra.forEach(b::claim);
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("rsa-1").build(), b.build());
        jwt.sign(new RSASSASigner(rsa));
        return jwt.serialize();
    }

    public String issue(String sub) throws JOSEException {
        return issue(sub, 300, AUDIENCE, ISSUER, 0, Map.of());
    }
}
