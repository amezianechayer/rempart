package rempart.iac.iam

policies contains p if {
	some p in input.resources

	# An attachment carries the facts of the policy it attaches (review of
	# M3-T03b).
	p.kind in {"iam_policy", "iam_role", "iam_attachment"}
}

# METADATA
# title: Permission « * » (toute action)
# custom:
#   control_id: IAM-001
#   severity: critical
#   remediation: least_privilege
#   frameworks: {}
deny contains f if {
	some p in policies
	not p.allow_any_action == false
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": p.address}
}

# METADATA
# title: Permission sur toute ressource (« * »)
# custom:
#   control_id: IAC-005
#   severity: high
#   remediation: least_privilege
#   frameworks: {}
deny contains f if {
	some p in policies
	not p.allow_any_resource == false
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": p.address}
}
