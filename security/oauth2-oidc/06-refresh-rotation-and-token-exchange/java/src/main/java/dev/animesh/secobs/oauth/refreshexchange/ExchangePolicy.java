// Lesson 06 (Java): RFC 8693 exchange rules: subject sent to the requester, allowed audience, scopes the
// audience defines, may_act, an act claim (nested for chains), never outliving the subject token.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.refreshexchange;

import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public final class ExchangePolicy {
    public static final class ExchangeError extends RuntimeException {
        private final String error;

        public ExchangeError(String error, String description) {
            super(description);
            this.error = error;
        }

        public String error() {
            return error;
        }
    }

    private final Map<String, Set<String>> allowedAudiences;
    private final Map<String, Set<String>> audienceScopes;
    private final long maxLifetimeSeconds;

    public ExchangePolicy(Map<String, Set<String>> allowedAudiences, Map<String, Set<String>> audienceScopes,
                          long maxLifetimeSeconds) {
        this.allowedAudiences = allowedAudiences;
        this.audienceScopes = audienceScopes;
        this.maxLifetimeSeconds = maxLifetimeSeconds;
    }

    public static ExchangePolicy lessonDefaults() {
        return new ExchangePolicy(Map.of("orders-api", Set.of("inventory-api")),
                Map.of("inventory-api", Set.of("inventory.read"), "orders-api", Set.of("orders.read")), 300);
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> exchange(Map<String, Object> subject, String requester, String audience, String scope,
                                        long now) {
        Object aud = subject.get("aud");
        Collection<?> auds = aud instanceof Collection<?> c ? c : List.of(String.valueOf(aud));
        if (!auds.contains(requester)) {
            throw new ExchangeError("invalid_request", "subject token was not issued to the requester");
        }
        if (!allowedAudiences.getOrDefault(requester, Set.of()).contains(audience)) {
            throw new ExchangeError("invalid_target", requester + " may not obtain tokens for " + audience);
        }
        Set<String> offered = audienceScopes.getOrDefault(audience, Set.of());
        Set<String> wanted = scope == null || scope.isBlank() ? new TreeSet<>(offered)
                : new TreeSet<>(Arrays.asList(scope.trim().split("\\s+")));
        if (!offered.containsAll(wanted)) {
            throw new ExchangeError("invalid_scope", "scopes not available for " + audience);
        }
        Object mayAct = subject.get("may_act");
        if (mayAct instanceof Map<?, ?> m && !requester.equals(m.get("sub"))) {
            throw new ExchangeError("invalid_request", "the subject token does not allow this actor");
        }
        Map<String, Object> act = new LinkedHashMap<>();
        act.put("sub", requester);
        if (subject.containsKey("act")) {
            act.put("act", subject.get("act"));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("iss", subject.get("iss"));
        out.put("sub", subject.get("sub"));
        out.put("aud", audience);
        out.put("azp", requester);
        out.put("scope", String.join(" ", wanted));
        out.put("act", act);
        out.put("iat", now);
        out.put("exp", Math.min(((Number) subject.get("exp")).longValue(), now + maxLifetimeSeconds));
        return out;
    }
}
