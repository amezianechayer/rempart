package policy_test

import (
	"fmt"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

// Third pass of the review of M3-T03b.

func vpcRule(name, cidr string, refs []string) plan.Resource {
	r := res("aws_vpc_security_group_ingress_rule."+name, "aws_vpc_security_group_ingress_rule", map[string]any{"cidr_ipv4": cidr, "from_port": 5432, "to_port": 5432, "ip_protocol": "tcp"})
	if refs != nil {
		r.References = map[string][]string{"security_group_id": refs}
	}
	return r
}

func inputOf(t *testing.T, rs ...plan.Resource) policy.IaCInput {
	t.Helper()
	in, err := policy.NewIaCInput(plan.Plan{FormatVersion: "1.2", Resources: rs}, policy.IaCContext{})
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// TestIaCRuleGroupResolved proves the fix of the high finding of the third
// pass: a rule belongs to a group only when its single reference designates
// a firewall of the plan; rules aimed at decoys (a data source, a resource
// of another kind, an absent address) are judged together; groups each under
// the threshold whose union reaches it are judged together too (residual
// reserve, also the union of the groups of one interface).
func TestIaCRuleGroupResolved(t *testing.T) {
	nines := nineBlocks(1, 224)
	t.Run("decoy_references", func(t *testing.T) {
		var rs []plan.Resource
		for i, c := range nines {
			rs = append(rs, vpcRule(fmt.Sprintf("r%d", i), fmt.Sprint(c), []string{fmt.Sprintf("aws_vpc.d%d", i)}))
		}
		for _, r := range inputOf(t, rs...).Resources {
			if r.Kind == "firewall_rule" && !internet(r) {
				t.Fatalf("%s: rule aimed at a decoy that is not a firewall, want judged with the unresolved rules", r.Address)
			}
		}
	})
	t.Run("decoy_groups", func(t *testing.T) {
		var rs []plan.Resource
		for i, c := range nines {
			rs = append(rs, res(fmt.Sprintf("aws_security_group.d%d", i), "aws_security_group", map[string]any{}))
			rs = append(rs, vpcRule(fmt.Sprintf("r%d", i), fmt.Sprint(c), []string{fmt.Sprintf("aws_security_group.d%d", i)}))
		}
		for _, r := range inputOf(t, rs...).Resources {
			if r.Kind == "firewall_rule" && !internet(r) {
				t.Fatalf("%s: groups each under the threshold reaching it together, want internet (residual reserve)", r.Address)
			}
		}
	})
	t.Run("sixteen_groups", func(t *testing.T) {
		var rs []plan.Resource
		for i := range 16 {
			rs = append(rs, res(fmt.Sprintf("aws_security_group.g%d", i), "aws_security_group", map[string]any{"ingress": []any{map[string]any{
				"cidr_blocks": []any{fmt.Sprintf("%d.0.0.0/9", 20+i)}, "ipv6_cidr_blocks": []any{}, "from_port": 5432, "to_port": 5432, "protocol": "tcp",
			}}}))
		}
		for _, r := range inputOf(t, rs...).Resources {
			if !internet(r) {
				t.Fatalf("%s: sixteen groups under the threshold, union 2^27, want internet", r.Address)
			}
		}
	})
	t.Run("narrow_groups_stay", func(t *testing.T) {
		in := inputOf(t,
			res("aws_security_group.a", "aws_security_group", map[string]any{}),
			vpcRule("r", "203.0.113.0/24", []string{"aws_security_group.a"}),
			res("aws_security_group.b", "aws_security_group", map[string]any{}),
			vpcRule("s", "10.0.0.0/8", []string{"aws_security_group.b"}),
		)
		for _, r := range in.Resources {
			if internet(r) {
				t.Errorf("%s: narrow public and private sources, want no internet", r.Address)
			}
		}
	})
	t.Run("nat64", func(t *testing.T) {
		if r := one(t, nsgRule([]any{"64:ff9b::/96"})); !internet(r) {
			t.Errorf("NAT64 prefix of the whole IPv4 space: %+v, want internet", r.Ingress)
		}
	})
}
