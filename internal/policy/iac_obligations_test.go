package policy_test

import (
	"os"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

func configured(r plan.Resource, attrs ...string) plan.Resource {
	r.Configured = append([]string{}, attrs...)
	return r
}

// TestIaCComputedRuleLists proves obligation (jd): a rule list unknown at
// plan time is the least safe reading only when the configuration writes it
// (or when the configuration is unknown); unknown and not written, it is
// computed by the provider from separate resources, judged on their own.
func TestIaCComputedRuleLists(t *testing.T) {
	wild := func(r policy.IaCResource) bool { return isTrue(r.AllowAnyAction) && isTrue(r.AllowAnyResource) }
	safe := func(r policy.IaCResource) bool {
		return r.AllowAnyAction != nil && !*r.AllowAnyAction && r.AllowAnyResource != nil && !*r.AllowAnyResource
	}
	role := unknown(res("aws_iam_role.r", "aws_iam_role", map[string]any{"name": "r"}), "inline_policy", "managed_policy_arns")
	if r := one(t, configured(role, "assume_role_policy", "name")); !safe(r) {
		t.Errorf("role without inline_policy nor managed_policy_arns written: %+v, want safe", r)
	}
	if r := one(t, configured(role, "inline_policy", "name")); !wild(r) {
		t.Errorf("role with inline_policy written and unknown: %+v, want wildcards", r)
	}
	if r := one(t, configured(role, "managed_policy_arns", "name")); !wild(r) {
		t.Errorf("role with managed_policy_arns written and unknown: %+v, want wildcards", r)
	}
	if r := one(t, role); !wild(r) {
		t.Errorf("role with an unknown configuration: %+v, want wildcards", r)
	}

	sg := unknown(res("aws_security_group.g", "aws_security_group", map[string]any{"name": "g"}), "ingress")
	if r := one(t, configured(sg, "name", "vpc_id")); len(r.Ingress) != 0 {
		t.Errorf("group without ingress written: %+v, want no ingress", r.Ingress)
	}
	if r := one(t, configured(sg, "ingress", "name")); !internet(r) {
		t.Errorf("group with ingress written and unknown: %+v, want internet", r.Ingress)
	}
	nsg := unknown(res("azurerm_network_security_group.n", "azurerm_network_security_group", map[string]any{"name": "n"}), "security_rule")
	if r := one(t, configured(nsg, "location", "name", "resource_group_name")); len(r.Ingress) != 0 {
		t.Errorf("NSG without security_rule written: %+v, want no ingress", r.Ingress)
	}
	if r := one(t, configured(nsg, "name", "security_rule")); !internet(r) {
		t.Errorf("NSG with security_rule written and unknown: %+v, want internet", r.Ingress)
	}

	// The real probe plan: its role writes neither list, IAM-001 no longer
	// fires on it.
	b, err := os.ReadFile("../plan/testdata/aws-probe.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	in, err := policy.NewIaCInput(p, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range in.Resources {
		if r.Address == "aws_iam_role.eks" && !safe(r) {
			t.Errorf("probe role: %+v, want safe", r)
		}
	}
}

// TestIaCLaunchTemplatesAndNodeGroups proves obligation (jf): a launch
// template is encrypted only when every EBS mapping is, and public when a
// network interface asks for a public address (or does not say); a node
// group with remote access and no source group opens SSH to the Internet,
// and is encrypted only through an encrypted launch template of the plan; an
// Azure node pool is encrypted with host encryption.
func TestIaCLaunchTemplatesAndNodeGroups(t *testing.T) {
	lt := func(after map[string]any) policy.IaCResource {
		return one(t, res("aws_launch_template.t", "aws_launch_template", after))
	}
	ebs := func(enc any) map[string]any {
		return map[string]any{"device_name": "/dev/xvda", "ebs": []any{map[string]any{"encrypted": enc, "volume_size": 20}}}
	}
	if r := lt(map[string]any{"block_device_mappings": []any{ebs("true")}, "network_interfaces": []any{map[string]any{"associate_public_ip_address": "false"}}}); !isTrue(r.Encrypted) || isTrue(r.PublicIP) {
		t.Errorf("template with an encrypted root mapping and a private interface: %+v, want encrypted, not public", r)
	}
	if r := lt(map[string]any{"block_device_mappings": []any{ebs("true"), ebs("false")}}); r.Encrypted == nil || *r.Encrypted {
		t.Errorf("template with one plain mapping: %+v, want not encrypted", r)
	}
	if r := lt(map[string]any{}); r.Encrypted == nil || *r.Encrypted {
		t.Errorf("template without mapping (volume of the image): %+v, want not encrypted", r)
	}
	if r := one(t, unknown(res("aws_launch_template.t", "aws_launch_template", map[string]any{"block_device_mappings": []any{ebs(nil)}}), "block_device_mappings")); r.Encrypted == nil || *r.Encrypted {
		t.Errorf("template with unknown mappings: %+v, want not encrypted", r)
	}
	for _, v := range []any{"true", nil} {
		if r := lt(map[string]any{"block_device_mappings": []any{ebs("true")}, "network_interfaces": []any{map[string]any{"associate_public_ip_address": v}}}); !isTrue(r.PublicIP) {
			t.Errorf("interface with associate_public_ip_address %v: %+v, want public", v, r)
		}
	}
	if r := lt(map[string]any{"block_device_mappings": []any{ebs("true")}, "network_interfaces": []any{map[string]any{"associate_public_ip_address": "false"}}}); r.PublicIP == nil || *r.PublicIP {
		t.Errorf("interface without public address: %+v, want not public", r)
	}

	ng := func(after map[string]any) plan.Resource {
		return res("aws_eks_node_group.n", "aws_eks_node_group", after)
	}
	if r := one(t, ng(map[string]any{"remote_access": []any{map[string]any{"ec2_ssh_key": "k", "source_security_group_ids": []any{}}}})); !internet(r) {
		t.Errorf("remote access without source group: %+v, want SSH open to the Internet", r.Ingress)
	}
	if r := one(t, ng(map[string]any{"remote_access": []any{map[string]any{"ec2_ssh_key": "k", "source_security_group_ids": []any{"sg-1"}}}})); len(r.Ingress) != 0 {
		t.Errorf("remote access from a group: %+v, want no Internet ingress", r.Ingress)
	}
	if r := one(t, unknown(ng(map[string]any{}), "remote_access")); !internet(r) {
		t.Errorf("unknown remote access: %+v, want SSH open to the Internet", r.Ingress)
	}
	if r := one(t, ng(map[string]any{})); len(r.Ingress) != 0 || r.Encrypted == nil || *r.Encrypted {
		t.Errorf("node group without remote access nor template: %+v, want no ingress, not encrypted", r)
	}
	tmpl := unknown(res("aws_launch_template.t", "aws_launch_template", map[string]any{"block_device_mappings": []any{ebs("true")}}), "id", "latest_version")
	group := ng(map[string]any{"launch_template": []any{map[string]any{}}})
	group.AfterUnknown = map[string]any{"launch_template": []any{map[string]any{"id": true, "version": true}}}
	group.References = map[string][]string{"launch_template": {"aws_launch_template.t"}}
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: []plan.Resource{tmpl, group}}, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range in.Resources {
		if r.Address == "aws_eks_node_group.n" && !isTrue(r.Encrypted) {
			t.Errorf("node group of an encrypted template: %+v, want encrypted", r)
		}
	}

	if r := one(t, res("azurerm_kubernetes_cluster_node_pool.p", "azurerm_kubernetes_cluster_node_pool", map[string]any{"host_encryption_enabled": true})); !isTrue(r.Encrypted) {
		t.Errorf("Azure pool with host encryption: %+v, want encrypted", r)
	}
	if r := one(t, res("azurerm_kubernetes_cluster_node_pool.p", "azurerm_kubernetes_cluster_node_pool", map[string]any{})); r.Encrypted == nil || *r.Encrypted {
		t.Errorf("Azure pool without host encryption: %+v, want not encrypted", r)
	}
}
