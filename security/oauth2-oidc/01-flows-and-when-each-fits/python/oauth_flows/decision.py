"""Which OAuth grant fits a client: the decision table, as code.

Author: Animesh Kumar Dubey

Three questions decide it (OAuth 2.1, draft-ietf-oauth-v2-1, section 4 and section 10):

1. Does a user take part? No: client credentials (the client acts as itself). That needs a client
   that can keep a credential: a secret, a private key, or a workload identity.
2. Can the user reach a browser on the device the client runs on? No (a TV, a CLI on a server):
   the device authorization grant (RFC 8628): the user approves on their phone.
3. Otherwise: authorization code with PKCE, for every client. A server-side app also
   authenticates to the token endpoint (a confidential client); a single-page app or a mobile app
   cannot keep a secret and is a public client, so PKCE is what binds the code to it.

Implicit and resource owner password credentials are not in OAuth 2.1. ``advise`` refuses them
and says what to use instead, instead of quietly picking them.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

AUTH_CODE_PKCE = "authorization_code+pkce"
CLIENT_CREDENTIALS = "client_credentials"
DEVICE_CODE = "device_code"
IMPLICIT = "implicit"
PASSWORD = "password"
REFUSED = "refused"

# The table the README prints: one row per grant, with the token endpoint's grant_type value.
FLOWS: list[dict] = [
    {"flow": AUTH_CODE_PKCE, "grant_type": "authorization_code", "user": "yes", "front_channel": "browser redirect",
     "client": "any (public or confidential)", "oauth_2_1": "required, PKCE mandatory",
     "use_for": "web apps, SPAs (through a BFF), mobile and desktop apps"},
    {"flow": CLIENT_CREDENTIALS, "grant_type": "client_credentials", "user": "no", "front_channel": "none",
     "client": "confidential only", "oauth_2_1": "kept",
     "use_for": "service to service, batch jobs, daemons"},
    {"flow": DEVICE_CODE, "grant_type": "urn:ietf:params:oauth:grant-type:device_code", "user": "yes, on a second device",
     "front_channel": "user types a code on a phone", "client": "usually public", "oauth_2_1": "separate RFC 8628",
     "use_for": "smart TVs, consoles, CLIs on headless machines"},
    {"flow": "refresh_token", "grant_type": "refresh_token", "user": "earlier", "front_channel": "none",
     "client": "the client the token was issued to", "oauth_2_1": "kept; public clients must rotate or bind",
     "use_for": "renewing access tokens without a new login"},
    {"flow": IMPLICIT, "grant_type": "(response_type=token)", "user": "yes", "front_channel": "token in the URL fragment",
     "client": "public", "oauth_2_1": "removed",
     "use_for": "nothing: tokens leak through history and scripts on the page; use authorization code + PKCE"},
    {"flow": PASSWORD, "grant_type": "password", "user": "yes", "front_channel": "the app collects the password",
     "client": "any", "oauth_2_1": "removed",
     "use_for": "nothing: the app sees the password, MFA and SSO are bypassed; use authorization code + PKCE"},
]


@dataclass(frozen=True)
class ClientProfile:
    """What we know about the client that wants tokens."""

    name: str
    user_present: bool
    can_keep_secret: bool
    has_browser: bool = True
    requested: str | None = None  # a grant someone asked for by name, e.g. "password"


@dataclass(frozen=True)
class Advice:
    flow: str
    client_type: str  # "confidential", "public" or "-"
    reason: str
    instead: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


def advise(p: ClientProfile) -> Advice:
    """The grant that fits ``p``, or a refusal with the reason and the replacement."""
    if p.requested == IMPLICIT:
        return Advice(REFUSED, "-", "implicit returns the access token in the URL fragment: it leaks through "
                      "browser history and any script on the page, and cannot be bound to the client",
                      instead=AUTH_CODE_PKCE)
    if p.requested == PASSWORD:
        return Advice(REFUSED, "-", "the password grant hands the user's password to the client and skips "
                      "MFA, SSO and consent at the identity provider", instead=AUTH_CODE_PKCE)
    if not p.user_present:
        if not p.can_keep_secret:
            return Advice(REFUSED, "-", "a client with no user must authenticate as itself, and this one "
                          "cannot keep a credential", instead="workload identity (a platform-issued key or token)")
        return Advice(CLIENT_CREDENTIALS, "confidential", "no user: the client acts on its own behalf")
    if not p.has_browser:
        return Advice(DEVICE_CODE, "confidential" if p.can_keep_secret else "public",
                      "the user cannot use a browser on this device, so they approve on a second one")
    client_type = "confidential" if p.can_keep_secret else "public"
    reason = ("a user signs in through the identity provider's page; PKCE binds the code to this client"
              + ("" if p.can_keep_secret else ", which is the only binding a public client has"))
    return Advice(AUTH_CODE_PKCE, client_type, reason)


# The profiles the README's decision table is built from (and the regression golden records).
EXAMPLES: list[ClientProfile] = [
    ClientProfile("server-rendered web app", user_present=True, can_keep_secret=True),
    ClientProfile("single-page app, no backend", user_present=True, can_keep_secret=False),
    ClientProfile("mobile app", user_present=True, can_keep_secret=False),
    ClientProfile("nightly billing job", user_present=False, can_keep_secret=True),
    ClientProfile("smart TV app", user_present=True, can_keep_secret=False, has_browser=False),
    ClientProfile("CLI on a build server", user_present=True, can_keep_secret=False, has_browser=False),
    ClientProfile("script with no credential store", user_present=False, can_keep_secret=False),
    ClientProfile("legacy SPA asking for implicit", user_present=True, can_keep_secret=False, requested=IMPLICIT),
    ClientProfile("first-party app asking for password", user_present=True, can_keep_secret=True, requested=PASSWORD),
]
