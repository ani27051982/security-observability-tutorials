# Tests for orders.rego, run with `opa test policy/` (the lesson's unit tests run them).
# Author: Animesh Kumar Dubey
package orders.authz_test

import data.orders.authz

alice := {"sub": "alice", "roles": ["customer"], "region": "eu", "scopes": ["orders.read", "orders.refund"]}

bob := {"sub": "bob", "roles": ["support"], "region": "eu", "scopes": ["orders.read", "orders.refund"]}

carol := {"sub": "carol", "roles": ["support"], "region": "us", "scopes": ["orders.read", "orders.refund"]}

dave := {"sub": "dave", "roles": ["supervisor"], "region": "eu", "scopes": ["orders.read", "orders.refund"]}

small := {"owner": "alice", "region": "eu", "amount": 40}

large := {"owner": "alice", "region": "eu", "amount": 250}

test_owner_reads_own_order if authz.allow with input as {"subject": alice, "action": "read", "resource": small}

test_customer_cannot_read_someone_elses_order if {
	not authz.allow with input as {"subject": alice, "action": "read", "resource": {"owner": "erin", "region": "eu", "amount": 1}}
}

test_support_reads_own_region_only if {
	authz.allow with input as {"subject": bob, "action": "read", "resource": small}
	not authz.allow with input as {"subject": carol, "action": "read", "resource": small}
}

test_support_refunds_small_amounts_in_region if {
	authz.allow with input as {"subject": bob, "action": "refund", "resource": small}
	not authz.allow with input as {"subject": bob, "action": "refund", "resource": large}
	not authz.allow with input as {"subject": carol, "action": "refund", "resource": small}
}

test_supervisor_refunds_large_amounts if authz.allow with input as {"subject": dave, "action": "refund", "resource": large}

test_nobody_refunds_their_own_order if {
	d := authz.decision with input as {"subject": dave, "action": "refund", "resource": {"owner": "dave", "region": "eu", "amount": 5}}
	not d.allow
	"nobody refunds their own order" in d.reasons
}

test_a_role_without_the_scope_is_not_enough if {
	no_scope := object.union(dave, {"scopes": ["orders.read"]})
	d := authz.decision with input as {"subject": no_scope, "action": "refund", "resource": large}
	not d.allow
	"the token does not carry the scope for this action" in d.reasons
}

test_unknown_actions_are_denied if {
	d := authz.decision with input as {"subject": dave, "action": "delete", "resource": small}
	not d.allow
	"no rule grants this" in d.reasons
}
