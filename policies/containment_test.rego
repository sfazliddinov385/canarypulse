package policies_test

import data.policies
import rego.v1

sample := {
	"subject": "canary",
	"tier": "standard",
	"registered": true,
	"preapproved": false,
	"approved_by": "",
	"approved_at": 0,
	"artifact_creator": "",
	"incident_actor": "session-a",
	"created_at": 0,
	"incident_start": 10,
	"incident_end": 30,
	"evidence": [
		"event-a",
	],
}

test_valid_registry if policies.decision == "auto_allow" with input as sample
test_protected if policies.decision == "block" with input as object.union(sample, {"tier": "prod_cicd"})

test_unknown if {
	item := object.union(sample, {"subject": "user_key", "tier": "unknown"})
	policies.decision == "needs_approval" with input as item
}

test_unregistered_canary_is_invalid if {
	item := object.union(sample, {"registered": false})
	policies.rule_id == "invalid" with input as item
}

test_missing if policies.decision == "block" with input as {}
test_bad_time if policies.decision == "block" with input as object.union(sample, {"incident_end": 1})

test_artifact if {
	item := object.union(sample, {
		"subject": "artifact",
		"artifact_creator": "session-a",
		"created_at": 15,
	})
	policies.decision == "auto_allow" with input as item
}

test_owner if {
	item := object.union(sample, {
		"subject": "user_key",
		"preapproved": true,
		"approved_by": "owner",
		"approved_at": 5,
	})
	policies.decision == "auto_allow" with input as item
}

test_review if policies.decision == "needs_approval" with input as object.union(sample, {"subject": "role"})
