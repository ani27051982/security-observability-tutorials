// Lesson 01 (Java): which OAuth 2.1 grant fits a client, and refusals for implicit and password.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.flows;

/**
 * The same three questions as the Python version: is a user there, can the device reach a
 * browser, can the client keep a credential. Implicit and password are refused with a reason.
 */
public final class FlowAdvisor {
    public static final String AUTH_CODE_PKCE = "authorization_code+pkce";
    public static final String CLIENT_CREDENTIALS = "client_credentials";
    public static final String DEVICE_CODE = "device_code";
    public static final String REFUSED = "refused";

    public record ClientProfile(String name, boolean userPresent, boolean canKeepSecret, boolean hasBrowser,
                                String requested) {
    }

    public record Advice(String flow, String clientType, String reason, String instead) {
    }

    private FlowAdvisor() {
    }

    public static Advice advise(ClientProfile p) {
        if ("implicit".equals(p.requested())) {
            return new Advice(REFUSED, "-", "implicit returns the access token in the URL fragment: it leaks "
                    + "through browser history and any script on the page", AUTH_CODE_PKCE);
        }
        if ("password".equals(p.requested())) {
            return new Advice(REFUSED, "-", "the password grant hands the user's password to the client and "
                    + "skips MFA, SSO and consent at the identity provider", AUTH_CODE_PKCE);
        }
        if (!p.userPresent()) {
            if (!p.canKeepSecret()) {
                return new Advice(REFUSED, "-", "a client with no user must authenticate as itself, and this one "
                        + "cannot keep a credential", "workload identity (a platform-issued key or token)");
            }
            return new Advice(CLIENT_CREDENTIALS, "confidential", "no user: the client acts on its own behalf", null);
        }
        String type = p.canKeepSecret() ? "confidential" : "public";
        if (!p.hasBrowser()) {
            return new Advice(DEVICE_CODE, type,
                    "the user cannot use a browser on this device, so they approve on a second one", null);
        }
        return new Advice(AUTH_CODE_PKCE, type,
                "a user signs in through the identity provider's page; PKCE binds the code to this client", null);
    }
}
