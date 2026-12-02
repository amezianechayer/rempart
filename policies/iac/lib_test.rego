package rempart.iac_test.lib

# Helpers of the iac pack tests (ADR 0014 D9). The tests live outside
# rempart.iac: the query data.rempart.iac[_].deny[_] never sees them.

# findings is the union of the outputs of every control of the pack.
findings contains f if {
	some f in data.rempart.iac[_].deny
}

# ko(id, inp): the control id fires on inp.
ko(id, inp) if {
	fs := findings with input as inp
	some f in fs
	f.control_id == id
}

# ok(id, inp): the control id does not fire on inp.
ok(id, inp) if not ko(id, inp)

res(addr, typ, kind, cloud, facts) := object.union(
	{"address": addr, "type": typ, "kind": kind, "cloud": cloud, "refs": {}, "taggable": true, "tag_keys": ["owner"], "ingress": []},
	facts,
)

# base is a compliant plan: a network with its flow log, a load balancer
# group open on 443, an application group open to the network only, a key
# with rotation, a private EKS cluster with its audit log, an IAM policy
# without wildcard, a private encrypted VM and disk, a private AKS cluster
# without local accounts and with its audit diagnostic, an Azure network with
# its flow log.
base := {
	"version": "1",
	"context": {
		"exposed_lb_security_groups": ["aws_security_group.lb"],
		"api_sources": ["203.0.113.0/24"],
		"required_tags": ["owner"],
	},
	"resources": [
		res("aws_vpc.v", "aws_vpc", "network", "aws", {}),
		res("aws_flow_log.v", "aws_flow_log", "flow_log", "aws", {"refs": {"vpc_id": ["aws_vpc.v"]}}),
		res("aws_security_group.lb", "aws_security_group", "firewall", "aws", {"ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 443, "to_port": 443, "protocol": "tcp", "internet": true}]}),
		res("aws_security_group.app", "aws_security_group", "firewall", "aws", {"ingress": [{"cidrs": ["10.0.0.0/16"], "from_port": 8080, "to_port": 8080, "protocol": "tcp", "internet": false}]}),
		res("aws_kms_key.k", "aws_kms_key", "key", "aws", {"key_rotation": true}),
		res("aws_eks_cluster.c", "aws_eks_cluster", "cluster", "aws", {"public_endpoint": false, "audit_log": true}),
		res("aws_iam_policy.p", "aws_iam_policy", "iam_policy", "aws", {"allow_any_action": false, "allow_any_resource": false}),
		res("aws_iam_role.r", "aws_iam_role", "iam_role", "aws", {"allow_any_action": false, "allow_any_resource": false}),
		res("aws_instance.i", "aws_instance", "vm", "aws", {"public_ip": false, "encrypted": true}),
		res("aws_ebs_volume.d", "aws_ebs_volume", "disk", "aws", {"encrypted": true}),
		res("azurerm_kubernetes_cluster.a", "azurerm_kubernetes_cluster", "cluster", "azure", {"public_endpoint": false, "local_accounts_disabled": true}),
		res("azurerm_monitor_diagnostic_setting.a", "azurerm_monitor_diagnostic_setting", "diagnostic", "azure", {"taggable": false, "tag_keys": [], "refs": {"target_resource_id": ["azurerm_kubernetes_cluster.a"]}, "audit_log": true}),
		res("azurerm_virtual_network.n", "azurerm_virtual_network", "network", "azure", {}),
		res("azurerm_network_watcher_flow_log.n", "azurerm_network_watcher_flow_log", "flow_log", "azure", {"refs": {"target_resource_id": ["azurerm_virtual_network.n"]}}),
		res("azurerm_network_interface.n", "azurerm_network_interface", "nic", "azure", {"public_ip": false}),
		res("azurerm_linux_virtual_machine.m", "azurerm_linux_virtual_machine", "vm", "azure", {"refs": {"network_interface_ids": ["azurerm_network_interface.n"]}, "public_ip": false, "encrypted": true}),
	],
}

patched(r, addr, facts) := object.union(r, facts) if r.address == addr

patched(r, addr, _) := r if r.address != addr

# patch(addr, facts): base with the facts of the resource addr replaced.
patch(addr, facts) := object.union(base, {"resources": [p | some r in base.resources; p := patched(r, addr, facts)]})

# without(addr): base without the resource addr.
without(addr) := object.union(base, {"resources": [r | some r in base.resources; r.address != addr]})

# plus(r): base with one more resource.
plus(r) := object.union(base, {"resources": array.concat(base.resources, [r])})

# The helpers are not a no-op: the base is compliant for every control, and
# a ko case fires.
test_base_compliant if count(findings) == 0 with input as base

test_ko_fires if ko("IAC-003", patch("aws_kms_key.k", {"key_rotation": false}))

test_ok_negates if not ok("IAC-003", patch("aws_kms_key.k", {"key_rotation": false}))
