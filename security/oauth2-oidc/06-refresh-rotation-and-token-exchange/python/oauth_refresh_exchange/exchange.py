"""RFC 8693 token exchange: trade a token you received for a narrower one to call the next service.

Author: Animesh Kumar Dubey

The orders API receives alice's token (``aud: orders-api``). To ask the inventory API on her
behalf, it must not forward that token (the inventory API would accept a token meant for someone
else, and any compromise of inventory could replay it at orders). It exchanges it:

    grant_type=urn:ietf:params:oauth:grant-type:token-exchange
    subject_token=<alice's token>  subject_token_type=...:access_token
    audience=inventory-api  scope=inventory.read

The rules ``ExchangePolicy`` enforces, each with its own error:

1. the subject token was issued *to* the requester (the requester is in its ``aud``): you can only
   exchange what was sent to you;
2. the requester may ask for that audience (``invalid_target`` otherwise, RFC 8693 2.2.2);
3. the scopes are ones the target audience defines and the requester may use (``invalid_scope``);
4. if the subject token names who may act for it (``may_act``), the requester must be that party;
5. the new token never outlives the subject token, and says who is acting: ``act: {sub: requester}``,
   nested when the subject token already had an actor (a chain of delegation).
"""

from __future__ import annotations

from dataclasses import dataclass, field

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class ExchangeError(Exception):
    def __init__(self, error: str, description: str):
        super().__init__(description)
        self.error = error


@dataclass
class ExchangePolicy:
    # which audiences a requester may obtain tokens for
    allowed_audiences: dict[str, set[str]] = field(default_factory=lambda: {"orders-api": {"inventory-api"}})
    # which scopes each audience defines
    audience_scopes: dict[str, set[str]] = field(default_factory=lambda: {"inventory-api": {"inventory.read"},
                                                                          "orders-api": {"orders.read"}})
    max_lifetime_s: int = 300

    def exchange(self, subject: dict, requester: str, audience: str, scope: str | None, now: int) -> dict:
        aud = subject.get("aud")
        if requester not in (aud if isinstance(aud, list) else [aud]):
            raise ExchangeError("invalid_request", "subject token was not issued to the requester")
        if audience not in self.allowed_audiences.get(requester, set()):
            raise ExchangeError("invalid_target", f"{requester} may not obtain tokens for {audience}")
        offered = self.audience_scopes.get(audience, set())
        wanted = set(scope.split()) if scope else offered
        if not wanted <= offered:
            raise ExchangeError("invalid_scope", f"scopes not available for {audience}: {sorted(wanted - offered)}")
        may_act = subject.get("may_act")
        if may_act and may_act.get("sub") != requester:
            raise ExchangeError("invalid_request", "the subject token does not allow this actor")
        act = {"sub": requester}
        if "act" in subject:
            act["act"] = subject["act"]  # keep the earlier actors: orders-api acting for gateway acting for alice
        return {"iss": subject["iss"], "sub": subject["sub"], "aud": audience, "azp": requester,
                "scope": " ".join(sorted(wanted)), "act": act, "iat": now,
                "exp": min(int(subject["exp"]), now + self.max_lifetime_s)}
