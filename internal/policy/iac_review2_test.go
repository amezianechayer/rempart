package policy_test

import (
	"fmt"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

// Second pass of the review of M3-T03b.

func nineBlocks(from, to int) []any {
	var out []any
	for i := from * 2; i < to*2; i++ {
		out = append(out, fmt.Sprintf("%d.%d.0.0/9", i/2, (i%2)*128))
	}
	return out
}

func nsgRule(prefixes []any) plan.Resource {
	return res("azurerm_network_security_rule.r", "azurerm_network_security_rule", map[string]any{
		"direction": "Inbound", "access": "Allow", "protocol": "Tcp",
		"source_address_prefixes": prefixes, "destination_port_range": "5432",
	})
}

// TestIaCInternetAddressCount proves the fix of the high finding of the
// second pass: the union of the public sources of a group counts as the
// Internet from 2^24 IPv4 or 2^96 IPv6 addresses, whatever space it leaves
// out; rules whose group is not resolved are judged together.
func TestIaCInternetAddressCount(t *testing.T) {
	cases := map[string]struct {
		prefixes []any
		want     bool
	}{
		"510_nine_without_0_8": {nineBlocks(1, 256), true},
		"446_nine_unicast":     {nineBlocks(1, 224), true},
		"two_public_nine":      {[]any{"8.0.0.0/9", "9.0.0.0/9"}, true},
		"one_public_nine":      {[]any{"8.0.0.0/9"}, false},
		"public_slash_24":      {[]any{"203.0.113.0/24"}, false},
		"private_only":         {[]any{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, false},
		"ipv6_two_slash_33":    {[]any{"2001::/33", "2001:0:8000::/33"}, true},
		"ipv6_slash_48":        {[]any{"2001:db8:1::/48"}, false},
		"ipv4_mapped_any":      {[]any{"::ffff:0.0.0.0/96"}, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := internet(one(t, nsgRule(c.prefixes))); got != c.want {
				t.Errorf("internet %v, want %v", got, c.want)
			}
		})
	}
	t.Run("unresolved_group_spread", func(t *testing.T) {
		var rules []plan.Resource
		for i, c := range nineBlocks(1, 3) {
			r := res(fmt.Sprintf("aws_vpc_security_group_ingress_rule.r%d", i), "aws_vpc_security_group_ingress_rule", map[string]any{"cidr_ipv4": c, "from_port": 5432, "to_port": 5432, "ip_protocol": "tcp", "security_group_id": "sg-0123"})
			rules = append(rules, r)
		}
		in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: rules}, policy.IaCContext{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range in.Resources {
			if !internet(r) {
				t.Errorf("%s: rules without a resolved group reaching 2^24 addresses together, want internet", r.Address)
			}
		}
	})
}

// TestIaCReviewTwoMediums proves the medium and low findings of the second
// pass fixed in the same cycle.
func TestIaCReviewTwoMediums(t *testing.T) {
	wild := func(r policy.IaCResource) bool { return isTrue(r.AllowAnyAction) && isTrue(r.AllowAnyResource) }
	// A known policy_arn is never overridden by the facts of a referenced
	// policy.
	pol := res("aws_iam_policy.p", "aws_iam_policy", map[string]any{"policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`})
	att := res("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", map[string]any{"role": "r", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"})
	att.References = map[string][]string{"policy_arn": {"aws_iam_policy.p"}}
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: []plan.Resource{pol, att}}, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range in.Resources {
		if r.Address == "aws_iam_role_policy_attachment.a" && !wild(r) {
			t.Errorf("known AdministratorAccess referencing a safe policy: %+v, want wildcards", r)
		}
	}
	// Duplicate keys at any level of a policy document.
	for _, doc := range []string{
		`{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}],"Statement":[]}`,
		`{"Statement":[{"Effect":"Allow","Action":"*","Action":"s3:GetObject","Resource":"*","Resource":"arn:aws:s3:::b/*"}]}`,
	} {
		if r := one(t, res("aws_iam_policy.p", "aws_iam_policy", map[string]any{"policy": doc})); !wild(r) {
			t.Errorf("document with duplicate keys %s: %+v, want wildcards", doc, r)
		}
	}
	// Azure direction and access in another case.
	r := one(t, res("azurerm_network_security_rule.r", "azurerm_network_security_rule", map[string]any{
		"direction": "inbound", "access": "allow", "protocol": "Tcp", "source_address_prefix": "Internet", "destination_port_range": "22",
	}))
	if !internet(r) {
		t.Errorf("inbound/allow in lower case: %+v, want an internet ingress", r.Ingress)
	}
	if r := one(t, res("azurerm_network_security_rule.r", "azurerm_network_security_rule", map[string]any{
		"direction": "Outbound", "access": "Allow", "protocol": "Tcp", "source_address_prefix": "Internet", "destination_port_range": "22",
	})); len(r.Ingress) != 0 {
		t.Errorf("known outbound rule: %+v, want no ingress", r.Ingress)
	}
}

// TestIaCCheckRecomputesInternet proves a low finding of the second pass: a
// forged input whose fact internet differs from the one computed from its
// sources is refused.
func TestIaCCheckRecomputesInternet(t *testing.T) {
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: []plan.Resource{nsgRule([]any{"0.0.0.0/0"})}}, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Check(); err != nil {
		t.Fatalf("computed input refused: %v", err)
	}
	in.Resources[0].Ingress[0].Internet = false
	if err := in.Check(); err == nil {
		t.Error("forged internet=false on 0.0.0.0/0 accepted, want refused")
	}
}
