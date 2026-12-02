package rempart.iac.kubernetes

import data.rempart.iac.lib

clusters contains c if {
	some c in input.resources
	c.kind == "cluster"
}

# METADATA
# title: API du cluster publique sans restriction de source
# custom:
#   control_id: K8S-001
#   severity: critical
#   remediation: make_private
#   frameworks: {}
deny contains f if {
	some c in clusters
	not c.public_endpoint == false
	some cidr in object.get(c, "public_cidrs", ["0.0.0.0/0"])
	not cidr in input.context.api_sources
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": c.address}
}

# METADATA
# title: Journal d'audit du cluster désactivé
# custom:
#   control_id: K8S-002
#   severity: high
#   remediation: enable_audit_log
#   frameworks: {}
deny contains f if {
	some c in clusters
	not audited(c)
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": c.address}
}

audited(c) if c.audit_log == true

audited(c) if {
	some d in input.resources
	d.kind == "diagnostic"
	d.audit_log == true
	lib.referenced(d, c.address)
}

# METADATA
# title: Comptes locaux du cluster AKS non désactivés
# custom:
#   control_id: IAC-007
#   severity: high
#   remediation: least_privilege
#   frameworks: {}
deny contains f if {
	some c in clusters
	c.cloud == "azure"
	not c.local_accounts_disabled == true
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": c.address}
}
