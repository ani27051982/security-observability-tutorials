// The decision table as data: the first rule whose condition holds decides. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.sessions;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;

public final class Decision {
    public enum Need {
        BROWSER_FIRST_PARTY, INSTANT_REVOCATION, MANY_INDEPENDENT_VERIFIERS, FEDERATED_IDENTITY, CLAIMS_CHANGE_OFTEN,
        LARGE_AUTHORIZATION_DATA, SERVICE_TO_SERVICE
    }

    public record Rule(Need when, String use, String because) {}

    public static final List<Rule> RULES = List.of(
            new Rule(Need.FEDERATED_IDENTITY, "JWT (an OIDC ID token is a JWT by definition)",
                    "use it once to establish a local session; do not use the ID token as an API credential"),
            new Rule(Need.LARGE_AUTHORIZATION_DATA, "opaque reference token + introspection, or a session",
                    "hundreds of permissions do not fit a cookie or an 8 KB header line; look them up instead"),
            new Rule(Need.BROWSER_FIRST_PARTY, "server session in an HttpOnly, Secure, SameSite cookie",
                    "same site means no cross-domain need; a session revokes instantly and is 55 bytes"),
            new Rule(Need.INSTANT_REVOCATION, "server session, or JWT + a deny-list (which is a lookup again)",
                    "a JWT works until exp; immediate revocation needs shared state either way"),
            new Rule(Need.CLAIMS_CHANGE_OFTEN, "session, or short JWT (5 min) re-issued on refresh", "a JWT freezes claims until exp"),
            new Rule(Need.MANY_INDEPENDENT_VERIFIERS, "short-lived JWT (5 to 15 min), keys from a JWKS",
                    "verification is local: no call to the issuer, no shared session store"),
            new Rule(Need.SERVICE_TO_SERVICE, "short-lived JWT (client credentials) or mTLS",
                    "machines do not log out; minutes-long tokens bound the damage of a leak"));

    private Decision() {}

    public static String recommend(Set<Need> needs) {
        for (Rule r : RULES) {
            if (needs.contains(r.when())) {
                return r.use();
            }
        }
        return "server session";
    }

    public static String recommend(Need first, Need... rest) {
        return recommend(EnumSet.of(first, rest));
    }
}
