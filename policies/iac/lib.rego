package rempart.iac.lib

# Shared predicates of the iac pack (ADR 0014 D9): no metadata, no deny.
# Every fact is read on the safe side: an absent fact fires the control.

# resources maps each address to its resource.
resources := {r.address: r | some r in input.resources}

# world: a source that is the whole Internet.
world(cidr) if cidr in {"0.0.0.0/0", "::/0"}

# referenced(r, addr): r references addr through any attribute.
referenced(r, addr) if {
	some refs in r.refs
	addr in refs
}

# exposed_lb_group(addr): addr is the group of an exposed load balancer of
# the graph.
exposed_lb_group(addr) if addr in input.context.exposed_lb_security_groups

# groups_of(r): the groups a firewall resource belongs to: itself for a
# group, the groups it references for a rule.
groups_of(r) := {r.address} if r.kind == "firewall"

groups_of(r) := {a | some refs in r.refs; some a in refs} if r.kind == "firewall_rule"
