/*
 * The issuer's public keys. An unknown key id fetches the JWKS again, at most every 30 s (every second
 * while the issuer does not answer): Spring's own source fetches for every unknown id, so tokens with
 * random ids would make this service an amplifier against the issuer. The twin of JwksCache in auth.py.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.RemoteKeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.net.URI;
import java.time.Duration;
import java.util.List;

final class IssuerKeys implements JWKSource<SecurityContext> {

    static final long REFRESH_NS = Duration.ofSeconds(30).toNanos();
    static final long RETRY_NS = Duration.ofSeconds(1).toNanos();
    private static final int TIMEOUT_MS = 5000;
    private static final int MAX_BYTES = 200_000;

    private final URI uri;
    private final long refreshNs;
    private volatile JWKSet keys = new JWKSet();
    private long nextFetch = System.nanoTime();
    private Exception failure;

    IssuerKeys(String uri) {
        this(uri, REFRESH_NS);
    }

    IssuerKeys(String uri, long refreshNs) {
        this.uri = URI.create(uri);
        this.refreshNs = refreshNs;
    }

    @Override
    public List<JWK> get(JWKSelector selector, SecurityContext context) throws KeySourceException {
        List<JWK> found = selector.select(keys);   // without the lock: a known key never waits for a slow issuer
        return found.isEmpty() ? fetched(selector) : found;
    }

    private synchronized List<JWK> fetched(JWKSelector selector) throws KeySourceException {
        List<JWK> found = selector.select(keys);   // another request may have fetched them while this one waited
        if (found.isEmpty() && System.nanoTime() - nextFetch >= 0) {
            try {
                keys = JWKSet.load(uri.toURL(), TIMEOUT_MS, TIMEOUT_MS, MAX_BYTES);
                failure = null;
                nextFetch = System.nanoTime() + refreshNs;
            } catch (Exception e) {
                failure = e;
                nextFetch = System.nanoTime() + RETRY_NS;
            }
            found = selector.select(keys);
        }
        if (found.isEmpty() && failure != null) {
            throw new RemoteKeySourceException("the issuer's keys are unavailable", failure);
        }
        return found;
    }
}
