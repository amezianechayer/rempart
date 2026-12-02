package policy_test

import (
	"slices"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

// TestFactTypeTableClosed proves D3 of ADR 0017: every type of the
// extractors of IaCInput is classified explicitly by the table of the formal
// model (a guard against forgetting one, as TestGraphSchemaExtension); a
// type outside the table is unsupported restrictive; the modeled network
// types are those of the lowering of D4.
func TestFactTypeTableClosed(t *testing.T) {
	types := policy.IaCTypes()
	if len(types) == 0 || !slices.IsSorted(types) {
		t.Fatalf("IaCTypes = %q, want a sorted non-empty list", types)
	}
	classes := []plan.TypeClass{plan.ClassModeled, plan.ClassIrrelevant, plan.ClassUnsupportedAdditive, plan.ClassUnsupportedRestrictive}
	for _, typ := range types {
		c, ok := plan.TypeClassOf(typ)
		if !ok || !slices.Contains(classes, c) {
			t.Errorf("type %s: class %q (in table %v)", typ, c, ok)
		}
	}
	if c, ok := plan.TypeClassOf("aws_some_future_type"); ok || c != plan.ClassUnsupportedRestrictive {
		t.Errorf("unknown type: %q %v, want unsupported restrictive outside the table", c, ok)
	}
	for _, typ := range []string{
		"aws_vpc", "aws_subnet", "aws_route_table", "aws_route", "aws_route_table_association", "aws_main_route_table_association",
		"aws_default_route_table", "aws_internet_gateway", "aws_security_group", "aws_vpc_security_group_ingress_rule",
		"aws_security_group_rule", "aws_instance", "aws_eip", "aws_db_instance", "aws_db_subnet_group",
	} {
		if c, _ := plan.TypeClassOf(typ); c != plan.ClassModeled {
			t.Errorf("network type %s: %q, want modeled", typ, c)
		}
	}
	for typ, want := range map[string]plan.TypeClass{
		"aws_network_acl": plan.ClassUnsupportedRestrictive, "aws_network_acl_rule": plan.ClassUnsupportedRestrictive,
		"aws_lb": plan.ClassUnsupportedAdditive, "aws_vpc_peering_connection": plan.ClassUnsupportedAdditive,
		"aws_network_interface": plan.ClassUnsupportedAdditive, "aws_eip_association": plan.ClassUnsupportedAdditive,
		"aws_internet_gateway_attachment": plan.ClassUnsupportedAdditive,
		"aws_kms_key":                     plan.ClassIrrelevant, "aws_cloudwatch_log_group": plan.ClassIrrelevant,
	} {
		if c, ok := plan.TypeClassOf(typ); !ok || c != want {
			t.Errorf("type %s: %q, want %q in the table", typ, c, want)
		}
	}
}
