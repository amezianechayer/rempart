package rempart.iac.data

# METADATA
# title: Disque ou volume non chiffré au repos
# custom:
#   control_id: IAC-002
#   severity: high
#   remediation: enable_encryption
#   frameworks: {}
deny contains f if {
	some r in input.resources
	r.kind in {"disk", "vm", "vm_template", "node_pool", "managed_db"}
	not r.encrypted == true
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": r.address}
}

# METADATA
# title: Clé de chiffrement sans rotation
# custom:
#   control_id: IAC-003
#   severity: medium
#   remediation: advisory
#   frameworks: {}
deny contains f if {
	some r in input.resources
	r.kind == "key"
	not r.key_rotation == true
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": r.address}
}
