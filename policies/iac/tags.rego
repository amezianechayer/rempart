package rempart.iac.tags

# METADATA
# title: Étiquette obligatoire absente
# custom:
#   control_id: IAC-008
#   severity: low
#   remediation: advisory
#   frameworks: {}
deny contains f if {
	some r in input.resources
	r.taggable == true
	some key in input.context.required_tags
	not key in r.tag_keys
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": r.address}
}
