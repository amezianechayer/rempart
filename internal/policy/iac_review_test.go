package policy_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

func one(t *testing.T, r plan.Resource) policy.IaCResource {
	t.Helper()
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: []plan.Resource{r}}, policy.IaCContext{})
	if err != nil {
		t.Fatalf("NewIaCInput: %v", err)
	}
	if len(in.Resources) != 1 {
		t.Fatalf("%d resources, want 1", len(in.Resources))
	}
	return in.Resources[0]
}

func unknown(r plan.Resource, attrs ...string) plan.Resource {
	r.AfterUnknown = map[string]any{}
	for _, a := range attrs {
		r.AfterUnknown[a] = true
	}
	return r
}

func internet(r policy.IaCResource) bool {
	return slices.ContainsFunc(r.Ingress, func(i policy.IngressRule) bool { return i.Internet })
}

func isTrue(b *bool) bool { return b != nil && *b }

// TestIaCUnknownLeastSafe proves the fix of the second high finding of the
// review of M3-T03b: every attribute an extractor reads, unknown at plan
// time, gives the least safe fact; an attribute that discriminates (type of a
// rule, direction, access) never drops the resource.
func TestIaCUnknownLeastSafe(t *testing.T) {
	cases := map[string]struct {
		r    plan.Resource
		want func(policy.IaCResource) bool
	}{
		"sg_rule_type": {unknown(res("aws_security_group_rule.r", "aws_security_group_rule", map[string]any{"cidr_blocks": []any{"0.0.0.0/0"}, "from_port": 5432, "to_port": 5432, "protocol": "tcp"}), "type"), internet},
		"sg_rule_ipv6": {unknown(res("aws_security_group_rule.r", "aws_security_group_rule", map[string]any{"type": "ingress", "from_port": 5432, "to_port": 5432, "protocol": "tcp"}), "ipv6_cidr_blocks"), internet},
		"sg_rule_cidr": {unknown(res("aws_security_group_rule.r", "aws_security_group_rule", map[string]any{"type": "ingress", "from_port": 5432, "to_port": 5432, "protocol": "tcp"}), "cidr_blocks"), internet},
		"sg_ingress":   {unknown(res("aws_security_group.g", "aws_security_group", map[string]any{}), "ingress"), internet},
		"vpc_rule_v4":  {unknown(res("aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", map[string]any{"from_port": 22, "to_port": 22, "ip_protocol": "tcp"}), "cidr_ipv4"), internet},
		"vpc_rule_v6":  {unknown(res("aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", map[string]any{"from_port": 22, "to_port": 22, "ip_protocol": "tcp"}), "cidr_ipv6"), internet},
		"nsg_rule_direction": {unknown(res("azurerm_network_security_rule.r", "azurerm_network_security_rule", map[string]any{
			"access": "Allow", "protocol": "Tcp", "source_address_prefix": "Internet", "destination_port_range": "22",
		}), "direction"), internet},
		"nsg_rule_access": {unknown(res("azurerm_network_security_rule.r", "azurerm_network_security_rule", map[string]any{
			"direction": "Inbound", "protocol": "Tcp", "source_address_prefix": "Internet", "destination_port_range": "22",
		}), "access"), internet},
		"nsg_rule_source": {unknown(res("azurerm_network_security_rule.r", "azurerm_network_security_rule", map[string]any{
			"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "destination_port_range": "22",
		}), "source_address_prefix"), internet},
		"nsg_rules": {unknown(res("azurerm_network_security_group.g", "azurerm_network_security_group", map[string]any{}), "security_rule"), internet},
		"instance_ip": {
			unknown(res("aws_instance.i", "aws_instance", map[string]any{"root_block_device": []any{map[string]any{"encrypted": true}}}), "associate_public_ip_address"),
			func(r policy.IaCResource) bool { return isTrue(r.PublicIP) },
		},
		"instance_root": {
			unknown(res("aws_instance.i", "aws_instance", map[string]any{"associate_public_ip_address": false}), "root_block_device"),
			func(r policy.IaCResource) bool { return r.Encrypted != nil && !*r.Encrypted },
		},
		"instance_ebs": {res("aws_instance.i", "aws_instance", map[string]any{
			"associate_public_ip_address": false, "root_block_device": []any{map[string]any{"encrypted": true}},
			"ebs_block_device": []any{map[string]any{"encrypted": false}},
		}), func(r policy.IaCResource) bool { return r.Encrypted != nil && !*r.Encrypted }},
		"ebs":       {unknown(res("aws_ebs_volume.d", "aws_ebs_volume", map[string]any{}), "encrypted"), func(r policy.IaCResource) bool { return r.Encrypted != nil && !*r.Encrypted }},
		"kms":       {unknown(res("aws_kms_key.k", "aws_kms_key", map[string]any{}), "enable_key_rotation"), func(r policy.IaCResource) bool { return r.KeyRotation != nil && !*r.KeyRotation }},
		"aks_local": {unknown(res("azurerm_kubernetes_cluster.a", "azurerm_kubernetes_cluster", map[string]any{"private_cluster_enabled": true}), "local_account_disabled"), func(r policy.IaCResource) bool { return r.LocalAccountsDisabled != nil && !*r.LocalAccountsDisabled }},
		"aks_private": {
			unknown(res("azurerm_kubernetes_cluster.a", "azurerm_kubernetes_cluster", map[string]any{"local_account_disabled": true}), "private_cluster_enabled"),
			func(r policy.IaCResource) bool {
				return isTrue(r.PublicEndpoint) && slices.Contains(r.PublicCIDRs, "0.0.0.0/0")
			},
		},
		"nic":        {unknown(res("azurerm_network_interface.n", "azurerm_network_interface", map[string]any{}), "ip_configuration"), func(r policy.IaCResource) bool { return isTrue(r.PublicIP) }},
		"diagnostic": {unknown(res("azurerm_monitor_diagnostic_setting.d", "azurerm_monitor_diagnostic_setting", map[string]any{}), "enabled_log"), func(r policy.IaCResource) bool { return r.AuditLog != nil && !*r.AuditLog }},
		"attachment_arn": {
			unknown(res("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", map[string]any{"role": "r"}), "policy_arn"),
			func(r policy.IaCResource) bool { return isTrue(r.AllowAnyAction) && isTrue(r.AllowAnyResource) },
		},
		"role_managed_arns": {
			unknown(res("aws_iam_role.r", "aws_iam_role", map[string]any{"name": "r"}), "managed_policy_arns"),
			func(r policy.IaCResource) bool { return isTrue(r.AllowAnyAction) && isTrue(r.AllowAnyResource) },
		},
		"role_assignment": {
			unknown(res("azurerm_role_assignment.a", "azurerm_role_assignment", map[string]any{}), "role_definition_name"),
			func(r policy.IaCResource) bool { return isTrue(r.AllowAnyAction) && isTrue(r.AllowAnyResource) },
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := one(t, c.r); !c.want(got) {
				t.Errorf("facts %+v, want the least safe reading", got)
			}
		})
	}
	t.Run("sg_rule_egress_known", func(t *testing.T) {
		r := one(t, res("aws_security_group_rule.r", "aws_security_group_rule", map[string]any{"type": "egress", "cidr_blocks": []any{"0.0.0.0/0"}, "from_port": 0, "to_port": 0, "protocol": "-1"}))
		if len(r.Ingress) != 0 {
			t.Errorf("a known egress rule: ingress %+v, want none", r.Ingress)
		}
	})
}

// TestIaCInternetCanonical proves the fix of the third high finding: the
// fact internet of a rule is computed in Go, true for a public source as wide
// as the threshold or wider, and for the public sources of a group whose
// union covers the whole Internet; private sources never.
func TestIaCInternetCanonical(t *testing.T) {
	sg := func(cidrs ...string) plan.Resource {
		var rules []any
		for _, c := range cidrs {
			rules = append(rules, map[string]any{"cidr_blocks": []any{c}, "ipv6_cidr_blocks": []any{}, "from_port": 5432, "to_port": 5432, "protocol": "tcp"})
		}
		return res("aws_security_group.g", "aws_security_group", map[string]any{"ingress": rules})
	}
	if r := one(t, sg("0.0.0.0/1", "128.0.0.0/1")); !internet(r) {
		t.Errorf("two halves of the Internet: %+v, want internet", r.Ingress)
	}
	if r := one(t, sg("8.0.0.0/8")); !internet(r) {
		t.Errorf("a public /8: %+v, want internet (threshold)", r.Ingress)
	}
	if r := one(t, sg("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")); internet(r) {
		t.Errorf("private ranges: %+v, want no internet", r.Ingress)
	}
	if r := one(t, sg("203.0.113.0/24")); internet(r) {
		t.Errorf("a public /24: %+v, want no internet", r.Ingress)
	}
	// 512 public /9 rules: none reaches the threshold, their union is the
	// whole IPv4 space.
	var halves []string
	for i := range 512 {
		halves = append(halves, fmt.Sprintf("%d.%d.0.0/9", i/2, (i%2)*128))
	}
	if r := one(t, sg(halves...)); !internet(r) {
		t.Errorf("512 /9 covering the Internet: want internet")
	}
	// Rules of one group spread over rule resources: their union counts.
	rule := func(name, cidr string) plan.Resource {
		r := res("aws_vpc_security_group_ingress_rule."+name, "aws_vpc_security_group_ingress_rule", map[string]any{"cidr_ipv4": cidr, "from_port": 5432, "to_port": 5432, "ip_protocol": "tcp"})
		r.References = map[string][]string{"security_group_id": {"aws_security_group.g"}}
		return r
	}
	var rules []plan.Resource
	for i, c := range halves {
		rules = append(rules, rule(fmt.Sprintf("r%d", i), c))
	}
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: rules}, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range in.Resources {
		if !internet(r) {
			t.Fatalf("%s: a rule of a group whose union covers the Internet, want internet", r.Address)
		}
	}
}

// TestIaCAttachedPolicies proves the fix of the fourth high finding: a policy
// attached by ARN is safe only when the ARN is known and in the closed list
// of the managed policies the modules need, or is a direct reference to a
// policy of the plan, whose facts it takes; anything else is the least safe.
func TestIaCAttachedPolicies(t *testing.T) {
	attach := func(arn any, refs []string) plan.Resource {
		r := res("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", map[string]any{"role": "r", "policy_arn": arn})
		if refs != nil {
			r.References = map[string][]string{"policy_arn": refs}
		}
		return r
	}
	wild := func(r policy.IaCResource) bool { return isTrue(r.AllowAnyAction) && isTrue(r.AllowAnyResource) }
	safe := func(r policy.IaCResource) bool {
		return r.AllowAnyAction != nil && !*r.AllowAnyAction && r.AllowAnyResource != nil && !*r.AllowAnyResource
	}
	if r := one(t, attach("arn:aws:iam::aws:policy/AdministratorAccess", nil)); !wild(r) {
		t.Errorf("AdministratorAccess: %+v, want wildcards", r)
	}
	if r := one(t, attach("arn:aws:iam::aws:policy/IAMFullAccess", nil)); !wild(r) {
		t.Errorf("IAMFullAccess outside the closed list: %+v, want wildcards", r)
	}
	if r := one(t, attach("arn:aws:iam::aws:policy/AmazonEKSClusterPolicy", nil)); !safe(r) {
		t.Errorf("AmazonEKSClusterPolicy: %+v, want safe", r)
	}
	pol := res("aws_iam_policy.p", "aws_iam_policy", map[string]any{"policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`})
	att := attach(nil, []string{"aws_iam_policy.p"})
	att.AfterUnknown = map[string]any{"policy_arn": true}
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: []plan.Resource{pol, att}}, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range in.Resources {
		if r.Address == "aws_iam_role_policy_attachment.a" && !safe(r) {
			t.Errorf("attachment of a safe policy of the plan: %+v, want its facts", r)
		}
	}
	if r := one(t, res("aws_iam_role.r", "aws_iam_role", map[string]any{"name": "r", "managed_policy_arns": []any{"arn:aws:iam::aws:policy/PowerUserAccess"}})); !wild(r) {
		t.Errorf("managed_policy_arns PowerUserAccess: %+v, want wildcards", r)
	}
	if r := one(t, res("azurerm_role_assignment.a", "azurerm_role_assignment", map[string]any{"role_definition_name": "Owner"})); !wild(r) {
		t.Errorf("Owner role: %+v, want wildcards", r)
	}
	if r := one(t, res("azurerm_role_assignment.a", "azurerm_role_assignment", map[string]any{"role_definition_name": "AcrPull"})); !safe(r) {
		t.Errorf("AcrPull role: %+v, want safe", r)
	}
	// A low finding of the review: the keys of a policy document are exact.
	dup := res("aws_iam_policy.p", "aws_iam_policy", map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}],"statement":[]}`})
	if r := one(t, dup); !wild(r) {
		t.Errorf("document with a statement key in another case: %+v, want wildcards", r)
	}
}
