package rempart.iac.lib

# Shared predicates of the iac pack (ADR 0014 D9): no metadata, no deny.
# Every fact is read on the safe side: an absent fact fires the control.

# resources maps each address to its resource.
resources := {r.address: r | some r in input.resources}

# referenced(r, addr): r references addr through any attribute.
referenced(r, addr) if {
	some refs in r.refs
	addr in refs
}

# exposed_lb_group(addr): addr is the group of an exposed load balancer of
# the graph.
exposed_lb_group(addr) if addr in input.context.exposed_lb_security_groups

# group_attr maps a firewall rule type to the attribute that attaches it to
# its group (its form is fixed by the static gate).
group_attr := {
	"aws_security_group_rule": "security_group_id",
	"aws_vpc_security_group_ingress_rule": "security_group_id",
	"azurerm_network_security_rule": "network_security_group_name",
}

# groups_of(r): the groups a firewall resource belongs to: itself for a
# group; for a rule, the single reference of its attachment attribute when it
# designates a firewall of the plan (third pass of the review of M3-T03b),
# none otherwise (an unresolved rule is never exempted).
groups_of(r) := {r.address} if r.kind == "firewall"

groups_of(r) := {a |
	refs := r.refs[group_attr[r.type]]
	count(refs) == 1
	a := refs[0]
	resources[a].kind == "firewall"
} if r.kind == "firewall_rule"
