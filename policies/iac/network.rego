package rempart.iac.network

import data.rempart.iac.lib

# METADATA
# title: Entrée depuis tout Internet hors groupe d'un équilibreur exposé
# custom:
#   control_id: IAC-001
#   severity: high
#   remediation: remove_exposure
#   frameworks: {}
deny contains f if {
	some r in input.resources
	r.kind in {"firewall", "firewall_rule", "node_pool"}
	some rule in r.ingress

	# The fact internet is computed in Go (review of M3-T03b): a public
	# source as wide as the threshold, or a group whose public sources cover
	# the whole Internet.
	rule.internet == true
	not lb_only(r)
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": r.address}
}

# lb_only(r): r belongs to groups of exposed load balancers only.
lb_only(r) if {
	groups := lib.groups_of(r)
	count(groups) > 0
	every g in groups {
		lib.exposed_lb_group(g)
	}
}

# METADATA
# title: Réseau sans journal de flux
# custom:
#   control_id: IAC-004
#   severity: medium
#   remediation: advisory
#   frameworks: {}
deny contains f if {
	some n in input.resources
	n.kind == "network"
	not has_flow_log(n.address)
	meta := rego.metadata.rule()
	f := {"control_id": meta.custom.control_id, "resource": n.address}
}

has_flow_log(addr) if {
	some l in input.resources
	l.kind == "flow_log"
	lib.referenced(l, addr)
}
