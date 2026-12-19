# Fine-grained authorization for the orders API: who may read or refund which order.
# Author: Animesh Kumar Dubey
#
# The API has already checked the token and its coarse scope. This policy decides on the user
# (roles, region), the action and the order (owner, region, amount). Query:
#   POST /v1/data/orders/authz/decision  {"input": {"subject": {...}, "action": "...", "resource": {...}}}
# and get {"allow": bool, "reasons": [...]}. Anything not granted is denied.
package orders.authz

default allow := false

subject := input.subject

resource := input.resource

same_region if subject.region == resource.region

# --- read --------------------------------------------------------------------------------------
grant contains "owner reads own order" if {
	input.action == "read"
	"orders.read" in subject.scopes
	resource.owner == subject.sub
}

grant contains "support reads orders of their region" if {
	input.action == "read"
	"orders.read" in subject.scopes
	"support" in subject.roles
	same_region
}

grant contains "supervisor reads any order" if {
	input.action == "read"
	"orders.read" in subject.scopes
	"supervisor" in subject.roles
}

# --- refund ------------------------------------------------------------------------------------
grant contains "support refunds up to 100 in their region" if {
	input.action == "refund"
	"orders.refund" in subject.scopes
	"support" in subject.roles
	same_region
	resource.amount <= 100
}

grant contains "supervisor refunds any amount" if {
	input.action == "refund"
	"orders.refund" in subject.scopes
	"supervisor" in subject.roles
}

# --- rules no grant can override -----------------------------------------------------------------
deny contains "nobody refunds their own order" if {
	input.action == "refund"
	resource.owner == subject.sub
}

deny contains "the token does not carry the scope for this action" if {
	needed := {"read": "orders.read", "refund": "orders.refund"}[input.action]
	not needed in subject.scopes
}

allow if {
	count(grant) > 0
	count(deny) == 0
}

reasons contains r if some r in grant

reasons contains r if some r in deny

reasons contains "no rule grants this" if count(grant) == 0

decision := {"allow": allow, "reasons": reasons}
