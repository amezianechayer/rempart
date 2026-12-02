package plan

import (
	"slices"
	"testing"
)

// Findings of the security review of M3P P2a (docs/STATUS.md, 2026-12-02).

func cfgExpr(typ, name, attr string, refs ...string) map[string]any {
	list := make([]any, len(refs))
	for i, r := range refs {
		list[i] = r
	}
	return map[string]any{
		"address": typ + "." + name, "mode": "managed", "type": typ, "name": name,
		"expressions": map[string]any{attr: map[string]any{"references": list}},
	}
}

// subnetPlan: a created instance whose subnet is unknown at plan time; the
// configuration of subnet_id references refs.
func subnetPlan(refs ...string) map[string]any {
	priv := map[string]any{"id": "subnet-p", "vpc_id": "vpc-1"}
	return map[string]any{
		"format_version": "1.2",
		"prior_state": map[string]any{"format_version": "1.0", "values": map[string]any{"root_module": map[string]any{
			"resources": []any{stateRes("aws_subnet.private", "aws_subnet", "private", priv)},
		}}},
		"configuration": map[string]any{"root_module": map[string]any{"resources": []any{cfgExpr("aws_instance", "web", "subnet_id", refs...)}}},
		"resource_changes": []any{
			change("aws_subnet.private", "aws_subnet", "private", []string{"no-op"}, priv, priv, nil),
			change("aws_instance.web", "aws_instance", "web", []string{"create"}, nil, map[string]any{"ami": "ami-1"}, map[string]any{"subnet_id": true}),
		},
	}
}

// TestIndirectReferenceNeverResolves: a reference through a local, a module
// output, each or a data source forbids the reading by configuration: the
// value stays unknown (review of P2a, second high finding).
func TestIndirectReferenceNeverResolves(t *testing.T) {
	for _, indirect := range []string{"local.pub", "module.net.subnet_id", "each.value", "data.aws_subnet.x"} {
		p := decodeT(t, subnetPlan("var.public", indirect, "aws_subnet.private.id", "aws_subnet.private"))
		i := slices.IndexFunc(p.Resources, func(r Resource) bool { return r.Address == "aws_instance.web" })
		if !slices.Contains(p.Resources[i].Indirect, "subnet_id") {
			t.Errorf("%s: Indirect %q, want subnet_id", indirect, p.Resources[i].Indirect)
		}
		_, cand, err := Transition(p)
		if err != nil {
			t.Fatal(err)
		}
		vm, _ := factsOf(cand, "aws_instance.web")
		if vm.Network.Subnet.Status != StatusUnknown {
			t.Errorf("%s: subnet %+v, want unknown", indirect, vm.Network.Subnet)
		}
	}
	// Control: a direct reference only still resolves.
	_, cand, err := Transition(decodeT(t, subnetPlan("aws_subnet.private.id", "aws_subnet.private")))
	if err != nil {
		t.Fatal(err)
	}
	if vm, _ := factsOf(cand, "aws_instance.web"); vm.Network.Subnet.Status != StatusKnown || vm.Network.Subnet.Address != "aws_subnet.private" {
		t.Errorf("direct reference: %+v, want known aws_subnet.private", vm.Network.Subnet)
	}
}

// TestEIPByInterfaceIsFree: an elastic IP bound through a network interface
// may be on any instance: its instance is unknown (review of P2a, third
// high finding); attributes of an instance outside the model are listed.
func TestEIPByInterfaceIsFree(t *testing.T) {
	m := networkPlan()
	rcs, _ := m["resource_changes"].([]any)
	vm, _ := rcs[4].(map[string]any)
	vc, _ := vm["change"].(map[string]any)
	after, _ := vc["after"].(map[string]any)
	after["network_interface"] = []any{map[string]any{"network_interface_id": "eni-2", "device_index": 1}}
	after["launch_template"] = []any{map[string]any{"id": "lt-1"}}
	m["resource_changes"] = append(rcs,
		change("aws_eip.byeni", "aws_eip", "byeni", []string{"create"}, nil, map[string]any{"domain": "vpc", "network_interface": "eni-1"}, map[string]any{"id": true}),
		change("aws_eip.unknown", "aws_eip", "unknown", []string{"create"}, nil, map[string]any{"domain": "vpc"}, map[string]any{"id": true, "network_interface": true}))
	_, cand, err := Transition(decodeT(t, m))
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"aws_eip.byeni", "aws_eip.unknown"} {
		if e, _ := factsOf(cand, addr); e.Network.Instance.Status != StatusUnknown {
			t.Errorf("%s: instance %+v, want unknown", addr, e.Network.Instance)
		}
	}
	inst, _ := factsOf(cand, "aws_instance.web")
	if !slices.Equal(inst.Network.Unread, []string{"launch_template", "network_interface"}) {
		t.Errorf("unread %q, want launch_template and network_interface", inst.Network.Unread)
	}
}

// TestMovedAndPartialPlans: previous_address is kept and carried by the
// facts; complete is decoded.
func TestMovedAndPartialPlans(t *testing.T) {
	m := networkPlan()
	rcs, _ := m["resource_changes"].([]any)
	vpc, _ := rcs[0].(map[string]any)
	vpc["previous_address"] = "aws_vpc.old"
	m["complete"] = false
	p := decodeT(t, m)
	if p.Complete == nil || *p.Complete {
		t.Errorf("complete %v, want false", p.Complete)
	}
	_, cand, err := Transition(p)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := factsOf(cand, "aws_vpc.main"); f.PreviousAddress != "aws_vpc.old" {
		t.Errorf("previous address %q", f.PreviousAddress)
	}
	if p := decodeT(t, networkPlan()); p.Complete != nil {
		t.Errorf("complete absent: %v, want nil", p.Complete)
	}
}

// TestConfigurationAllowList (second pass of the review of P2a): an unknown
// value is read from the configuration only when every reference of the
// attribute is R or R.<identifier> of one resource R; a variable (root or
// module), another attribute of R or any other reference leaves it unknown.
func TestConfigurationAllowList(t *testing.T) {
	cases := []struct {
		refs  []string
		known bool
	}{
		{[]string{"aws_subnet.private.id", "aws_subnet.private"}, true},
		{[]string{"aws_subnet.private[0].id", "aws_subnet.private[0]", "aws_subnet.private"}, true},
		{[]string{"var.public", "aws_subnet.private.id", "aws_subnet.private"}, false},
		{[]string{"aws_subnet.private.available_ip_address_count", "aws_subnet.private", "aws_subnet.private.id"}, false},
		{[]string{"count.index", "aws_subnet.private.id", "aws_subnet.private"}, false},
		{[]string{"aws_subnet.private.arn", "aws_subnet.private"}, false},
	}
	for _, c := range cases {
		_, cand, err := Transition(decodeT(t, subnetPlan(c.refs...)))
		if err != nil {
			t.Fatal(err)
		}
		vm, _ := factsOf(cand, "aws_instance.web")
		if got := vm.Network.Subnet.Status == StatusKnown; got != c.known {
			t.Errorf("%q: subnet %+v, want known %v", c.refs, vm.Network.Subnet, c.known)
		}
	}
	// A refreshed public address of an instance is read.
	m := networkPlan()
	rcs, _ := m["resource_changes"].([]any)
	vm, _ := rcs[4].(map[string]any)
	vc, _ := vm["change"].(map[string]any)
	after, _ := vc["after"].(map[string]any)
	after["public_ip"] = "203.0.113.5"
	_, cand, err := Transition(decodeT(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := factsOf(cand, "aws_instance.web"); f.Network.PublicAddress.Status != StatusKnown || !f.Network.PublicAddress.Value {
		t.Errorf("public address %+v, want known true", f.Network.PublicAddress)
	}
}
