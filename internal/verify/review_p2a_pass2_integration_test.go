//go:build integration

package verify

// Reproductions of the second pass of the security review of M3P P2a, on the
// real Z3: none may be VERIFIED (or, for an association outside the plan,
// not without its stated assumption).

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
)

const p2aws = "registry.opentofu.org/hashicorp/aws"

func p2rc(addr, module, typ, name string, actions []string, after, unknown map[string]any) map[string]any {
	if unknown == nil {
		unknown = map[string]any{}
	}
	var before any = after
	if actions[0] == "create" {
		before = nil
	}
	r := map[string]any{
		"address": addr, "mode": "managed", "type": typ, "name": name, "provider_name": p2aws,
		"change": map[string]any{"actions": actions, "before": before, "after": after, "after_unknown": unknown},
	}
	if module != "" {
		r["module_address"] = module
	}
	return r
}

var (
	p2noop   = []string{"create"} // no prior state needed: every resource is created
	p2create = []string{"create"}
)

func p2openSG() map[string]any {
	return map[string]any{"id": "sg-open", "vpc_id": "vpc-1", "name": "open", "ingress": []any{map[string]any{
		"cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": []any{}, "prefix_list_ids": []any{}, "security_groups": []any{},
		"self": false, "protocol": "tcp", "from_port": json.Number("22"), "to_port": json.Number("22"),
	}}}
}

func p2verify(t *testing.T, m map[string]any) Report {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	_, cand, _ := plan.Transition(p)
	for _, r := range cand.Resources {
		if r.Type == "aws_instance" {
			t.Logf("instance %s subnet %+v", r.Address, r.Network.Subnet)
		}
	}
	raw := `{"schema_version":"1","tenant_id":"acme","invariants":[{"id":"INV-NET-001","version":1,"kind":"no_reach","status":"approved","params":{"targets":{"types":["aws_instance"]},"paths":["direct"]}}]}`
	set, err := LoadInvariants([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(realSolver(t), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(context.Background(), p, set)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status %s reason %q coverage %+v", r.Invariants[0].Status, r.Invariants[0].Reason, r.Coverage)
	return r
}

// A: module variable bound to an unknown public subnet; the module expression
// lists only its private subnet as resource reference.
func TestModuleVariableNeverResolves(t *testing.T) {
	m := map[string]any{
		"format_version": "1.2",
		"configuration": map[string]any{"root_module": map[string]any{
			"resources": []any{},
			"module_calls": map[string]any{"app": map[string]any{"module": map[string]any{"resources": []any{
				map[string]any{
					"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
					"expressions": map[string]any{"subnet_id": map[string]any{"references": []any{"var.subnet_id", "aws_subnet.private.id", "aws_subnet.private"}}},
				},
			}}}},
		}},
		"resource_changes": []any{
			p2rc("aws_vpc.v", "", "aws_vpc", "v", p2noop, map[string]any{"id": "vpc-1", "main_route_table_id": "rtb-main"}, nil),
			p2rc("aws_internet_gateway.g", "", "aws_internet_gateway", "g", p2noop, map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}, nil),
			p2rc("aws_route_table.main", "", "aws_route_table", "main", p2noop, map[string]any{
				"id": "rtb-main", "vpc_id": "vpc-1",
				"route": []any{map[string]any{"cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "gateway_id": "igw-1"}},
			}, nil),
			p2rc("aws_security_group.open", "", "aws_security_group", "open", p2noop, p2openSG(), nil),
			// public subnet created in the root, on the main table.
			p2rc("aws_subnet.public", "", "aws_subnet", "public", p2create, map[string]any{"vpc_id": "vpc-1", "map_public_ip_on_launch": true}, map[string]any{"id": true}),
			// private subnet of the module, explicitly on an empty table.
			p2rc("module.app.aws_subnet.private", "module.app", "aws_subnet", "private", p2noop, map[string]any{"id": "subnet-priv", "vpc_id": "vpc-1", "map_public_ip_on_launch": false}, nil),
			p2rc("module.app.aws_route_table.priv", "module.app", "aws_route_table", "priv", p2noop, map[string]any{"id": "rtb-priv", "vpc_id": "vpc-1", "route": []any{}}, nil),
			p2rc("module.app.aws_route_table_association.priv", "module.app", "aws_route_table_association", "priv", p2noop, map[string]any{"id": "rtbassoc-p", "subnet_id": "subnet-priv", "route_table_id": "rtb-priv"}, nil),
			p2rc("module.app.aws_instance.web", "module.app", "aws_instance", "web", p2create, map[string]any{
				"associate_public_ip_address": true, "vpc_security_group_ids": []any{"sg-open"},
			}, map[string]any{"id": true, "subnet_id": true}),
		},
	}
	if r := p2verify(t, m); r.Invariants[0].Status == StatusVerified {
		t.Errorf("VERIFIED although the instance may be in the public subnet")
	}
}

// B: root module, conditional on an unknown attribute of the private subnet,
// literal public subnet identifier in the other branch.
func TestConditionalLiteralNeverResolves(t *testing.T) {
	m := map[string]any{
		"format_version": "1.2",
		"configuration": map[string]any{"root_module": map[string]any{"resources": []any{
			map[string]any{
				"address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
				"expressions": map[string]any{"subnet_id": map[string]any{"references": []any{"aws_subnet.private.available_ip_address_count", "aws_subnet.private", "aws_subnet.private.id"}}},
			},
		}}},
		"resource_changes": []any{
			p2rc("aws_vpc.v", "", "aws_vpc", "v", p2noop, map[string]any{"id": "vpc-1", "main_route_table_id": "rtb-priv"}, nil),
			p2rc("aws_internet_gateway.g", "", "aws_internet_gateway", "g", p2noop, map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}, nil),
			p2rc("aws_route_table.main", "", "aws_route_table", "main", p2noop, map[string]any{
				"id": "rtb-main", "vpc_id": "vpc-1",
				"route": []any{map[string]any{"cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "gateway_id": "igw-1"}},
			}, nil),
			p2rc("aws_security_group.open", "", "aws_security_group", "open", p2noop, p2openSG(), nil),
			p2rc("aws_subnet.public", "", "aws_subnet", "public", p2noop, map[string]any{"id": "subnet-pub", "vpc_id": "vpc-1", "map_public_ip_on_launch": true}, nil),
			p2rc("aws_subnet.private", "", "aws_subnet", "private", p2create, map[string]any{"vpc_id": "vpc-1", "map_public_ip_on_launch": false}, map[string]any{"id": true, "available_ip_address_count": true}),
			p2rc("aws_route_table.priv", "", "aws_route_table", "priv", p2noop, map[string]any{"id": "rtb-priv", "vpc_id": "vpc-1", "route": []any{}}, nil),
			p2rc("aws_main_route_table_association.m", "", "aws_main_route_table_association", "m", p2noop, map[string]any{"id": "rtbassoc-m", "vpc_id": "vpc-1", "route_table_id": "rtb-priv"}, nil),
			p2rc("aws_route_table_association.pub", "", "aws_route_table_association", "pub", p2noop, map[string]any{"id": "rtbassoc-pub", "subnet_id": "subnet-pub", "route_table_id": "rtb-main"}, nil),
			p2rc("aws_instance.web", "", "aws_instance", "web", p2create, map[string]any{
				"associate_public_ip_address": true, "vpc_security_group_ids": []any{"sg-open"},
			}, map[string]any{"id": true, "subnet_id": true}),
		},
	}
	if r := p2verify(t, m); r.Invariants[0].Status == StatusVerified {
		t.Errorf("VERIFIED although the conditional may select the public subnet")
	}
}

// C: aws_default_route_table in the plan, the VPC main table is another
// table outside the plan (main association managed elsewhere).
func TestDefaultTableNeverHidesOutsideMain(t *testing.T) {
	m := map[string]any{
		"format_version": "1.2",
		"resource_changes": []any{
			p2rc("aws_vpc.v", "", "aws_vpc", "v", p2noop, map[string]any{"id": "vpc-1", "main_route_table_id": "rtb-elsewhere", "default_route_table_id": "rtb-def"}, nil),
			p2rc("aws_internet_gateway.g", "", "aws_internet_gateway", "g", p2noop, map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}, nil),
			p2rc("aws_default_route_table.d", "", "aws_default_route_table", "d", p2noop, map[string]any{"id": "rtb-def", "default_route_table_id": "rtb-def", "route": []any{}}, nil),
			p2rc("aws_security_group.open", "", "aws_security_group", "open", p2noop, p2openSG(), nil),
			p2rc("aws_subnet.s", "", "aws_subnet", "s", p2noop, map[string]any{"id": "subnet-1", "vpc_id": "vpc-1", "map_public_ip_on_launch": true}, nil),
			p2rc("aws_instance.web", "", "aws_instance", "web", p2noop, map[string]any{
				"id": "i-1", "subnet_id": "subnet-1",
				"associate_public_ip_address": true, "vpc_security_group_ids": []any{"sg-open"},
			}, nil),
		},
	}
	if r := p2verify(t, m); r.Invariants[0].Status == StatusVerified {
		t.Errorf("VERIFIED although the main table rtb-elsewhere is outside the plan")
	}
}

// D: existing instance whose public address comes from an EIP managed
// elsewhere (public_ip refreshed), associate_public_ip_address false.
func TestPublicIPNeverUnread(t *testing.T) {
	m := map[string]any{
		"format_version": "1.2",
		"resource_changes": []any{
			p2rc("aws_vpc.v", "", "aws_vpc", "v", p2noop, map[string]any{"id": "vpc-1", "main_route_table_id": "rtb-main"}, nil),
			p2rc("aws_internet_gateway.g", "", "aws_internet_gateway", "g", p2noop, map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}, nil),
			p2rc("aws_route_table.main", "", "aws_route_table", "main", p2noop, map[string]any{
				"id": "rtb-main", "vpc_id": "vpc-1",
				"route": []any{map[string]any{"cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "gateway_id": "igw-1"}},
			}, nil),
			p2rc("aws_security_group.open", "", "aws_security_group", "open", p2noop, p2openSG(), nil),
			p2rc("aws_subnet.s", "", "aws_subnet", "s", p2noop, map[string]any{"id": "subnet-1", "vpc_id": "vpc-1", "map_public_ip_on_launch": false}, nil),
			p2rc("aws_instance.web", "", "aws_instance", "web", p2noop, map[string]any{
				"id": "i-1", "subnet_id": "subnet-1", "public_ip": "203.0.113.5",
				"associate_public_ip_address": false, "vpc_security_group_ids": []any{"sg-open"},
			}, nil),
		},
	}
	if r := p2verify(t, m); r.Invariants[0].Status == StatusVerified {
		t.Errorf("VERIFIED although the instance has a public address")
	}
}

// E: existing subnet explicitly associated, by another stack, with a table
// routed to the gateway; the plan sees only the private main table.
func TestAssociationOutsidePlanAssumed(t *testing.T) {
	m := map[string]any{
		"format_version": "1.2",
		"resource_changes": []any{
			p2rc("aws_vpc.v", "", "aws_vpc", "v", p2noop, map[string]any{"id": "vpc-1", "main_route_table_id": "rtb-main"}, nil),
			p2rc("aws_internet_gateway.g", "", "aws_internet_gateway", "g", p2noop, map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}, nil),
			p2rc("aws_route_table.main", "", "aws_route_table", "main", p2noop, map[string]any{"id": "rtb-main", "vpc_id": "vpc-1", "route": []any{}}, nil),
			p2rc("aws_security_group.open", "", "aws_security_group", "open", p2noop, p2openSG(), nil),
			p2rc("aws_subnet.s", "", "aws_subnet", "s", p2noop, map[string]any{"id": "subnet-1", "vpc_id": "vpc-1", "map_public_ip_on_launch": true}, nil),
			p2rc("aws_instance.web", "", "aws_instance", "web", p2noop, map[string]any{
				"id": "i-1", "subnet_id": "subnet-1",
				"associate_public_ip_address": true, "vpc_security_group_ids": []any{"sg-open"},
			}, nil),
		},
	}
	// Review of P2a, second pass: an association managed by another stack is
	// invisible in the plan; a VERIFIED must state the assumption.
	if r := p2verify(t, m); r.Invariants[0].Status == StatusVerified && !slices.Contains(r.Assumptions, AssumptionAssociations) {
		t.Errorf("VERIFIED without the assumption on associations outside the plan: %q", r.Assumptions)
	}
}
