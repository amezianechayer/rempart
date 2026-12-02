//go:build integration

package verify

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/amezianechayer/rempart/internal/plan"
)

// Reproductions of the four high findings of the security review of M3P
// P2a, on the real Z3: none may be VERIFIED.

func reviewRes(addr, typ string, after, unknown map[string]any, refs map[string][]string) plan.Resource {
	if unknown == nil {
		unknown = map[string]any{}
	}
	return plan.Resource{
		Address: addr, Mode: plan.ModeManaged, Type: typ, Name: addr[len(typ)+1:],
		ProviderName: "registry.opentofu.org/hashicorp/aws", Actions: []plan.Action{plan.ActionCreate},
		After: after, AfterUnknown: unknown, References: refs, Configured: []string{},
	}
}

func reviewBase() []plan.Resource {
	return []plan.Resource{
		reviewRes("aws_vpc.v", "aws_vpc", map[string]any{"id": "vpc-1", "main_route_table_id": "rtb-main"}, nil, nil),
		reviewRes("aws_internet_gateway.g", "aws_internet_gateway", map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}, nil, nil),
		reviewRes("aws_subnet.pub", "aws_subnet", map[string]any{"id": "subnet-1", "vpc_id": "vpc-1", "map_public_ip_on_launch": true}, nil, nil),
		reviewRes("aws_route_table.rt", "aws_route_table", map[string]any{
			"id": "rtb-1", "vpc_id": "vpc-1",
			"route": []any{map[string]any{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}},
		}, nil, nil),
		reviewRes("aws_route_table_association.a", "aws_route_table_association", map[string]any{"id": "rtbassoc-1", "subnet_id": "subnet-1", "route_table_id": "rtb-1"}, nil, nil),
	}
}

func openGroup() plan.Resource {
	return reviewRes("aws_security_group.open", "aws_security_group", map[string]any{
		"id": "sg-open", "vpc_id": "vpc-1",
		"ingress": []any{map[string]any{"protocol": "tcp", "from_port": json.Number("22"), "to_port": json.Number("22"), "cidr_blocks": []any{"0.0.0.0/0"}}},
	}, nil, nil)
}

func neverVerified(t *testing.T, rs []plan.Resource) {
	t.Helper()
	raw := `{"schema_version":"1","tenant_id":"acme","invariants":[{"id":"INV-NET-001","version":1,"kind":"no_reach","status":"approved","params":{"targets":{"types":["aws_instance"]},"paths":["direct"]}}]}`
	set, err := LoadInvariants([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(realSolver(t), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(context.Background(), plan.Plan{FormatVersion: "1.2", Resources: rs}, set)
	if err != nil {
		t.Fatal(err)
	}
	if r.Invariants[0].Status == StatusVerified {
		t.Fatalf("VERIFIED: %+v", r.Invariants[0])
	}
}

// TestUnresolvedGroupNeverVerifies: an instance whose only group is not
// managed by the plan, with or without a managed closed group.
func TestUnresolvedGroupNeverVerifies(t *testing.T) {
	rs := append(reviewBase(), reviewRes("aws_instance.web", "aws_instance", map[string]any{
		"id": "i-1", "subnet_id": "subnet-1",
		"associate_public_ip_address": true, "vpc_security_group_ids": []any{"sg-shared"},
	}, nil, nil))
	neverVerified(t, rs)
	neverVerified(t, append(rs, reviewRes("aws_security_group.closed", "aws_security_group", map[string]any{"id": "sg-closed", "vpc_id": "vpc-1", "ingress": []any{}}, nil, nil)))
}

// TestUnknownMainAssociationNeverHides: a main association of unknown VPC.
func TestUnknownMainAssociationNeverHides(t *testing.T) {
	inst := reviewRes("aws_instance.web", "aws_instance", map[string]any{
		"id": "i-1", "subnet_id": "subnet-2",
		"associate_public_ip_address": true, "vpc_security_group_ids": []any{"sg-open"},
	}, nil, nil)
	sub := reviewRes("aws_subnet.s2", "aws_subnet", map[string]any{"id": "subnet-2", "vpc_id": "vpc-1"}, nil, nil)
	rs := []plan.Resource{
		reviewBase()[0], reviewBase()[1], sub, inst, openGroup(),
		reviewRes("aws_route_table.iso", "aws_route_table", map[string]any{"id": "rtb-iso", "vpc_id": "vpc-9", "route": []any{}}, nil, nil),
		reviewRes("aws_main_route_table_association.m", "aws_main_route_table_association", map[string]any{"vpc_id": nil, "route_table_id": "rtb-iso"}, map[string]any{"vpc_id": true, "id": true}, nil),
	}
	neverVerified(t, rs)
}

// TestIndirectReferenceNeverVerifies: an unknown subnet whose expression
// goes through a local.
func TestIndirectReferenceNeverVerifies(t *testing.T) {
	inst := reviewRes("aws_instance.web", "aws_instance", map[string]any{
		"id":                          "i-1",
		"associate_public_ip_address": true, "vpc_security_group_ids": []any{"sg-open"},
	}, map[string]any{"subnet_id": true},
		map[string][]string{"subnet_id": {"aws_subnet.private"}})
	inst.Indirect = []string{"subnet_id"}
	rs := append(reviewBase(), inst, openGroup(),
		reviewRes("aws_subnet.private", "aws_subnet", map[string]any{"id": "subnet-p", "vpc_id": "vpc-1", "map_public_ip_on_launch": false}, nil, nil),
		reviewRes("aws_route_table.priv", "aws_route_table", map[string]any{"id": "rtb-p", "vpc_id": "vpc-1", "route": []any{}}, nil, nil),
		reviewRes("aws_route_table_association.p", "aws_route_table_association", map[string]any{"id": "rtbassoc-p", "subnet_id": "subnet-p", "route_table_id": "rtb-p"}, nil, nil))
	neverVerified(t, rs)
}

// TestEIPByInterfaceNeverVerifies: an elastic IP bound through the primary
// interface of an instance without public address.
func TestEIPByInterfaceNeverVerifies(t *testing.T) {
	inst := reviewRes("aws_instance.web", "aws_instance", map[string]any{
		"id": "i-1", "subnet_id": "subnet-1", "primary_network_interface_id": "eni-1",
		"associate_public_ip_address": false, "vpc_security_group_ids": []any{"sg-open"},
	}, nil, nil)
	eip := reviewRes("aws_eip.ip", "aws_eip", map[string]any{"domain": "vpc", "network_interface": "eni-1"}, map[string]any{"id": true, "public_ip": true}, nil)
	neverVerified(t, append(reviewBase(), inst, openGroup(), eip))
}
