package policies

import rego.v1

default decision := "block"

decision := data.config.rules[rule_id].decision

# METADATA
# entrypoint: true
result := {"decision": decision, "rule_ids": [rule_id], "reasons": [data.config.rules[rule_id].reason]}

valid if {
	[ok, _] := json.match_schema(input, data.config.schema)
	ok
	input.incident_start <= input.incident_end
}

default rule_id := "review"

rule_id := "invalid" if {
	not valid
} else := "protected" if {
	input.tier in {"prod_cicd", "break_glass"}
} else := "unknown" if {
	input.tier == "unknown"
} else := "canary" if {
	input.subject == "canary"
	input.registered
} else := "artifact" if {
	input.subject == "artifact"
	count(input.evidence) > 0
	input.incident_actor != ""
	input.artifact_creator == input.incident_actor
	input.created_at >= input.incident_start
	input.created_at <= input.incident_end
} else := "preapproved" if {
	input.subject == "user_key"
	input.preapproved
	trim_space(input.approved_by) != ""
	input.approved_at > 0
	input.approved_at <= input.incident_start
	count(input.evidence) > 0
}
