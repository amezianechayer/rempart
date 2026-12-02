package rempart.iac_test.controls

import data.rempart.iac_test.lib

# IAC-001: ingress from the whole Internet outside the group of an exposed
# load balancer.
test_iac_001_ok if lib.ok("IAC-001", lib.base)

test_iac_001_ko if lib.ko("IAC-001", lib.patch("aws_security_group.app", {"ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 22, "to_port": 22, "protocol": "tcp", "internet": true}]}))

# A split of the Internet into public halves (review of M3-T03b): the fact
# internet is computed in Go.
test_iac_001_ko_split if lib.ko("IAC-001", lib.patch("aws_security_group.app", {"ingress": [
	{"cidrs": ["0.0.0.0/1"], "from_port": 5432, "to_port": 5432, "protocol": "tcp", "internet": true},
	{"cidrs": ["128.0.0.0/1"], "from_port": 5432, "to_port": 5432, "protocol": "tcp", "internet": true},
]}))

test_iac_001_ok_public_narrow if lib.ok("IAC-001", lib.patch("aws_security_group.app", {"ingress": [{"cidrs": ["203.0.113.0/24"], "from_port": 443, "to_port": 443, "protocol": "tcp", "internet": false}]}))

test_iac_001_ko_ipv6 if lib.ko("IAC-001", lib.patch("aws_security_group.app", {"ingress": [{"cidrs": ["::/0"], "from_port": 443, "to_port": 443, "protocol": "tcp", "internet": true}]}))

# The rule opens the group app to the Internet: every ingress rule of the
# group carries the fact (second pass of the review of M3-T03b).
test_iac_001_ko_rule if {
	inp := lib.patch("aws_security_group.app", {"ingress": [{"cidrs": ["10.0.0.0/16"], "from_port": 8080, "to_port": 8080, "protocol": "tcp", "internet": true}]})
	lib.ko("IAC-001", object.union(inp, {"resources": array.concat(inp.resources, [lib.res(
		"aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", "firewall_rule", "aws",
		{"refs": {"security_group_id": ["aws_security_group.app"]}, "ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 0, "to_port": 65535, "protocol": "all", "internet": true}]},
	)])}))
}

test_iac_001_ok_rule_of_lb if lib.ok("IAC-001", lib.plus(lib.res(
	"aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", "firewall_rule", "aws",
	{"refs": {"security_group_id": ["aws_security_group.lb"]}, "ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 443, "to_port": 443, "protocol": "tcp", "internet": true}]},
)))

# A rule belongs to a group only through its attachment attribute and only
# when that group is a firewall of the plan (third pass of the review of
# M3-T03b): a forged reference never exempts it.
test_iac_001_ko_rule_lb_other_attribute if lib.ko("IAC-001", lib.plus(lib.res(
	"aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", "firewall_rule", "aws",
	{"refs": {"description": ["aws_security_group.lb"]}, "ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 5432, "to_port": 5432, "protocol": "tcp", "internet": true}]},
)))

test_iac_001_ko_rule_group_not_in_plan if lib.ko("IAC-001", object.union(lib.without("aws_security_group.lb"), {"resources": array.concat(lib.without("aws_security_group.lb").resources, [lib.res(
	"aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", "firewall_rule", "aws",
	{"refs": {"security_group_id": ["aws_security_group.lb"]}, "ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 5432, "to_port": 5432, "protocol": "tcp", "internet": true}]},
)])}))

test_iac_001_ko_azure if lib.ko("IAC-001", lib.plus(lib.res(
	"azurerm_network_security_rule.r", "azurerm_network_security_rule", "firewall_rule", "azure",
	{"taggable": false, "tag_keys": [], "ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 3389, "to_port": 3389, "protocol": "tcp", "internet": true}]},
)))

# IAC-002: disk or VM not encrypted at rest.
test_iac_002_ok if lib.ok("IAC-002", lib.base)

test_iac_002_ko_disk if lib.ko("IAC-002", lib.patch("aws_ebs_volume.d", {"encrypted": false}))

test_iac_002_ko_vm if lib.ko("IAC-002", lib.patch("aws_instance.i", {"encrypted": false}))

# IAC-003: key without rotation.
test_iac_003_ok if lib.ok("IAC-003", lib.base)

test_iac_003_ko if lib.ko("IAC-003", lib.patch("aws_kms_key.k", {"key_rotation": false}))

# IAC-004: network without flow log.
test_iac_004_ok if lib.ok("IAC-004", lib.base)

test_iac_004_ko if lib.ko("IAC-004", lib.without("aws_flow_log.v"))

test_iac_004_ko_azure if lib.ko("IAC-004", lib.without("azurerm_network_watcher_flow_log.n"))

test_iac_004_ko_other_target if lib.ko("IAC-004", lib.patch("aws_flow_log.v", {"refs": {"vpc_id": ["aws_vpc.other"]}}))

# IAM-001 (as in the design pack): an Allow on any action.
test_iam_001_ok if lib.ok("IAM-001", lib.base)

test_iam_001_ko if lib.ko("IAM-001", lib.patch("aws_iam_policy.p", {"allow_any_action": true}))

test_iam_001_ko_role if lib.ko("IAM-001", lib.patch("aws_iam_role.r", {"allow_any_action": true}))

# A policy attached by ARN (review of M3-T03b): its facts come from Go.
test_iam_001_ko_attachment if lib.ko("IAM-001", lib.plus(lib.res(
	"aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", "iam_attachment", "aws",
	{"taggable": false, "tag_keys": [], "allow_any_action": true, "allow_any_resource": true},
)))

test_iam_001_ok_attachment if lib.ok("IAM-001", lib.plus(lib.res(
	"aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", "iam_attachment", "aws",
	{"taggable": false, "tag_keys": [], "allow_any_action": false, "allow_any_resource": false},
)))

# IAC-005: an Allow on any resource.
test_iac_005_ok if lib.ok("IAC-005", lib.base)

test_iac_005_ko if lib.ko("IAC-005", lib.patch("aws_iam_policy.p", {"allow_any_resource": true}))

# IAC-006: VM with a public IP, directly or through its interface.
test_iac_006_ok if lib.ok("IAC-006", lib.base)

test_iac_006_ko if lib.ko("IAC-006", lib.patch("aws_instance.i", {"public_ip": true}))

test_iac_006_ko_nic if lib.ko("IAC-006", lib.patch("azurerm_network_interface.n", {"public_ip": true}))

test_iac_006_ko_eip if lib.ko("IAC-006", lib.plus(lib.res("aws_eip.e", "aws_eip", "public_ip", "aws", {"refs": {"instance": ["aws_instance.i"]}, "public_ip": true})))

# Review of M3P P2a: a managed database is a compute exposure and an
# encryption subject too (aws_db_instance, kind managed_db).
db(facts) := lib.res("aws_db_instance.d", "aws_db_instance", "managed_db", "aws", facts)

test_iac_006_ok_private_db if lib.ok("IAC-006", lib.plus(db({"public_ip": false, "encrypted": true})))

test_iac_006_ko_public_db if lib.ko("IAC-006", lib.plus(db({"public_ip": true, "encrypted": true})))

test_iac_002_ok_encrypted_db if lib.ok("IAC-002", lib.plus(db({"public_ip": false, "encrypted": true})))

test_iac_002_ko_db if lib.ko("IAC-002", lib.plus(db({"public_ip": false, "encrypted": false})))

# IAC-007: AKS with local accounts.
test_iac_007_ok if lib.ok("IAC-007", lib.base)

test_iac_007_ko if lib.ko("IAC-007", lib.patch("azurerm_kubernetes_cluster.a", {"local_accounts_disabled": false}))

# IAC-008: a required tag key missing on a taggable resource.
test_iac_008_ok if lib.ok("IAC-008", lib.base)

test_iac_008_ko if lib.ko("IAC-008", lib.patch("aws_vpc.v", {"tag_keys": ["Name"]}))

test_iac_008_ok_not_taggable if lib.ok("IAC-008", lib.plus(lib.res(
	"aws_route_table_association.a", "aws_route_table_association", "assoc", "aws",
	{"taggable": false, "tag_keys": []},
)))

# K8S-001 (as in the design pack): public API of a cluster with a source
# outside the sources of the graph.
test_k8s_001_ok if lib.ok("K8S-001", lib.base)

test_k8s_001_ok_graph_sources if lib.ok("K8S-001", lib.patch("aws_eks_cluster.c", {"public_endpoint": true, "public_cidrs": ["203.0.113.0/24"]}))

test_k8s_001_ko if lib.ko("K8S-001", lib.patch("aws_eks_cluster.c", {"public_endpoint": true, "public_cidrs": ["0.0.0.0/0"]}))

test_k8s_001_ko_aks if lib.ko("K8S-001", lib.patch("azurerm_kubernetes_cluster.a", {"public_endpoint": true, "public_cidrs": ["198.51.100.0/24"]}))

# K8S-002 (as in the design pack): cluster audit log off.
test_k8s_002_ok if lib.ok("K8S-002", lib.base)

test_k8s_002_ko if lib.ko("K8S-002", lib.patch("aws_eks_cluster.c", {"audit_log": false}))

test_k8s_002_ko_aks if lib.ko("K8S-002", lib.without("azurerm_monitor_diagnostic_setting.a"))

test_k8s_002_ko_aks_other_category if lib.ko("K8S-002", lib.patch("azurerm_monitor_diagnostic_setting.a", {"audit_log": false}))

# Obligation (jf): launch templates and node groups.
test_iac_002_ok_launch_template if lib.ok("IAC-002", lib.plus(lib.res("aws_launch_template.t", "aws_launch_template", "vm_template", "aws", {"encrypted": true, "public_ip": false})))

test_iac_002_ko_launch_template if lib.ko("IAC-002", lib.plus(lib.res("aws_launch_template.t", "aws_launch_template", "vm_template", "aws", {"encrypted": false, "public_ip": false})))

test_iac_006_ok_launch_template if lib.ok("IAC-006", lib.plus(lib.res("aws_launch_template.t", "aws_launch_template", "vm_template", "aws", {"encrypted": true, "public_ip": false})))

test_iac_006_ko_launch_template if lib.ko("IAC-006", lib.plus(lib.res("aws_launch_template.t", "aws_launch_template", "vm_template", "aws", {"encrypted": true, "public_ip": true})))

test_iac_002_ko_node_group if lib.ko("IAC-002", lib.plus(lib.res("aws_eks_node_group.n", "aws_eks_node_group", "node_pool", "aws", {"encrypted": false})))

test_iac_001_ko_node_group_ssh if lib.ko("IAC-001", lib.plus(lib.res(
	"aws_eks_node_group.n", "aws_eks_node_group", "node_pool", "aws",
	{"encrypted": false, "ingress": [{"cidrs": ["0.0.0.0/0"], "from_port": 22, "to_port": 22, "protocol": "tcp", "internet": true}]},
)))

test_iac_001_ok_node_group_no_remote_access if lib.ok("IAC-001", lib.plus(lib.res("aws_eks_node_group.n", "aws_eks_node_group", "node_pool", "aws", {"encrypted": false})))
