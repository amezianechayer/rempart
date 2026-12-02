package plan

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

// Transition and typed facts (ADR 0017 D3, cycle 1b of
// docs/plans/M3P-P2a-formal-model.md).

func change(addr, typ, name string, actions []string, before, after, unknown map[string]any) map[string]any {
	if unknown == nil {
		unknown = map[string]any{}
	}
	return map[string]any{
		"address": addr, "mode": "managed", "type": typ, "name": name, "provider_name": awsProvider,
		"change": map[string]any{"actions": actions, "before": before, "after": after, "after_unknown": unknown},
	}
}

func cfgRes(typ, name string, refs map[string]string) map[string]any {
	expr := map[string]any{}
	for attr, target := range refs {
		expr[attr] = map[string]any{"references": []any{target + ".id", target}}
	}
	return map[string]any{"address": typ + "." + name, "mode": "managed", "type": typ, "name": name, "provider_config_key": "aws", "expressions": expr, "schema_version": 0}
}

// networkPlan: a VPC and a subnet kept, a security group updated (its
// inline rule opened to the Internet), an instance created in the subnet
// with references only known from the configuration, a route table
// destroyed, an internet gateway in the prior state without any change
// entry.
func networkPlan() map[string]any {
	vpc := map[string]any{"id": "vpc-1", "cidr_block": "10.0.0.0/16", "main_route_table_id": "rtb-main", "tags": map[string]any{"tier": "data", "Name": "free text, never read"}}
	subnet := map[string]any{"id": "subnet-1", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "map_public_ip_on_launch": false}
	sgBefore := map[string]any{"id": "sg-1", "vpc_id": "vpc-1", "name": "web", "ingress": []any{}}
	sgAfter := map[string]any{"id": "sg-1", "vpc_id": "vpc-1", "name": "web", "ingress": []any{map[string]any{
		"cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": []any{}, "prefix_list_ids": []any{}, "security_groups": []any{},
		"self": false, "protocol": "tcp", "from_port": json.Number("22"), "to_port": json.Number("22"),
	}}}
	rt := map[string]any{"id": "rtb-1", "vpc_id": "vpc-1", "route": []any{map[string]any{"cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "gateway_id": "igw-1"}}}
	igw := map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}
	prior := []any{
		stateRes("aws_vpc.main", "aws_vpc", "main", vpc),
		stateRes("aws_subnet.a", "aws_subnet", "a", subnet),
		stateRes("aws_security_group.web", "aws_security_group", "web", sgBefore),
		stateRes("aws_route_table.old", "aws_route_table", "old", rt),
		stateRes("aws_internet_gateway.gw", "aws_internet_gateway", "gw", igw),
	}
	return map[string]any{
		"format_version": "1.2", "terraform_version": "1.13.2",
		"prior_state": map[string]any{"format_version": "1.0", "values": map[string]any{"root_module": map[string]any{"resources": prior}}},
		"configuration": map[string]any{"root_module": map[string]any{"resources": []any{
			cfgRes("aws_instance", "web", map[string]string{"subnet_id": "aws_subnet.a", "vpc_security_group_ids": "aws_security_group.web"}),
		}}},
		"resource_changes": []any{
			change("aws_vpc.main", "aws_vpc", "main", []string{"no-op"}, vpc, vpc, nil),
			change("aws_subnet.a", "aws_subnet", "a", []string{"no-op"}, subnet, subnet, nil),
			change("aws_security_group.web", "aws_security_group", "web", []string{"update"}, sgBefore, sgAfter, nil),
			change("aws_route_table.old", "aws_route_table", "old", []string{"delete"}, rt, nil, nil),
			change("aws_instance.web", "aws_instance", "web", []string{"create"}, nil,
				map[string]any{"ami": "ami-1", "instance_type": "t3.micro"},
				map[string]any{"id": true, "subnet_id": true, "vpc_security_group_ids": true, "associate_public_ip_address": true}),
		},
	}
}

func decodeT(t *testing.T, m map[string]any) Plan {
	t.Helper()
	p, err := Decode(marshal(t, m))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return p
}

func factsOf(s Snapshot, addr string) (ResourceFacts, bool) {
	i := slices.IndexFunc(s.Resources, func(r ResourceFacts) bool { return r.Address == addr })
	if i < 0 {
		return ResourceFacts{}, false
	}
	return s.Resources[i], true
}

func addrs(s Snapshot) []string {
	var out []string
	for _, r := range s.Resources {
		out = append(out, r.Address)
	}
	return out
}

// TestPlanDecodeTransition proves D3 of ADR 0017: Transition builds the
// prior snapshot from prior_state and the candidate from the changes; a
// destroyed resource leaves the candidate, a created one enters it, a prior
// resource without change entry stays (bound to the prior); both snapshots
// are sorted by address; references are resolved by identifier in the
// prior, and by configuration where the candidate value is unknown.
func TestPlanDecodeTransition(t *testing.T) {
	prior, cand, err := Transition(decodeT(t, networkPlan()))
	if err != nil {
		t.Fatalf("Transition: %v", err)
	}
	if prior.Side != SidePrior || cand.Side != SideCandidate {
		t.Errorf("sides %q %q", prior.Side, cand.Side)
	}
	wantPrior := []string{"aws_internet_gateway.gw", "aws_route_table.old", "aws_security_group.web", "aws_subnet.a", "aws_vpc.main"}
	wantCand := []string{"aws_instance.web", "aws_internet_gateway.gw", "aws_security_group.web", "aws_subnet.a", "aws_vpc.main"}
	if !reflect.DeepEqual(addrs(prior), wantPrior) || !reflect.DeepEqual(addrs(cand), wantCand) {
		t.Fatalf("prior %q candidate %q, want %q and %q", addrs(prior), addrs(cand), wantPrior, wantCand)
	}
	// Prior: identifiers resolved to addresses.
	sub, _ := factsOf(prior, "aws_subnet.a")
	if sub.Class != ClassModeled || sub.Network == nil || sub.Network.VPC.Status != StatusKnown || sub.Network.VPC.Address != "aws_vpc.main" {
		t.Errorf("prior subnet facts %+v", sub)
	}
	if sub.Network.VPC.From != (Provenance{Address: "aws_subnet.a", Attr: "vpc_id", Side: SidePrior}) {
		t.Errorf("provenance %+v", sub.Network.VPC.From)
	}
	if sub.Network.PublicOnLaunch.Status != StatusKnown || sub.Network.PublicOnLaunch.Value {
		t.Errorf("map_public_ip_on_launch %+v", sub.Network.PublicOnLaunch)
	}
	rt, _ := factsOf(prior, "aws_route_table.old")
	if rt.Network.RoutesStatus != StatusKnown || len(rt.Network.Routes) != 1 ||
		rt.Network.Routes[0].Target.Address != "aws_internet_gateway.gw" ||
		!reflect.DeepEqual(rt.Network.Routes[0].Destination.Value, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) {
		t.Errorf("prior route table %+v", rt.Network)
	}
	sgPrior, _ := factsOf(prior, "aws_security_group.web")
	if sgPrior.Network.IngressStatus != StatusKnown || len(sgPrior.Network.Ingress) != 0 {
		t.Errorf("prior group ingress %+v", sgPrior.Network)
	}
	// Candidate: the rule opened by the update.
	sg, _ := factsOf(cand, "aws_security_group.web")
	if len(sg.Network.Ingress) != 1 {
		t.Fatalf("candidate group ingress %+v", sg.Network.Ingress)
	}
	rule := sg.Network.Ingress[0]
	if rule.Protocol.Value != "tcp" || rule.Ports.Low != 22 || rule.Ports.High != 22 || rule.Ports.Status != StatusKnown ||
		!reflect.DeepEqual(rule.Sources.Value, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) || rule.Self.Value || rule.SourceGroup.Status != StatusAbsent {
		t.Errorf("candidate rule %+v", rule)
	}
	if rule.From.Address != "aws_security_group.web" || rule.From.Attr != "ingress" || rule.From.Side != SideCandidate {
		t.Errorf("rule provenance %+v", rule.From)
	}
	// Candidate: the created instance, references from configuration.
	vm, _ := factsOf(cand, "aws_instance.web")
	if vm.Network.Subnet.Status != StatusKnown || vm.Network.Subnet.Address != "aws_subnet.a" {
		t.Errorf("instance subnet %+v", vm.Network.Subnet)
	}
	if vm.Network.SecurityGroups.Status != StatusKnown || !reflect.DeepEqual(vm.Network.SecurityGroups.Addresses, []string{"aws_security_group.web"}) {
		t.Errorf("instance groups %+v", vm.Network.SecurityGroups)
	}
	if vm.Network.PublicIP.Status != StatusUnknown {
		t.Errorf("instance public IP %+v, want unknown", vm.Network.PublicIP)
	}
	vpc, _ := factsOf(cand, "aws_vpc.main")
	if vpc.Tags.Status != StatusKnown || vpc.Tags.Value["tier"] != "data" {
		t.Errorf("tags %+v", vpc.Tags)
	}
	if _, ok := vpc.Tags.Value["Name"]; ok {
		t.Error("a tag value outside the closed grammar is kept")
	}
}

// TestFactsFiveStatuses proves D3 of ADR 0017: each fact is known, unknown,
// absent or unsupported (a value outside its closed grammar, a float at a
// modeled position), never a free string; stale is never produced in M3P
// and reads as unknown.
func TestFactsFiveStatuses(t *testing.T) {
	m := networkPlan()
	rcs, _ := m["resource_changes"].([]any)
	rc, _ := rcs[2].(map[string]any)
	c, _ := rc["change"].(map[string]any)
	after, _ := c["after"].(map[string]any)
	after["ingress"] = []any{
		map[string]any{"cidr_blocks": []any{"not a cidr"}, "protocol": "tcp", "from_port": json.Number("22.5"), "to_port": json.Number("22"), "self": false},
		map[string]any{"cidr_blocks": []any{"10.0.0.0/8"}, "protocol": "gre", "from_port": json.Number("0"), "to_port": json.Number("0"), "self": true},
		map[string]any{"cidr_blocks": []any{}, "protocol": "-1", "from_port": json.Number("0"), "to_port": json.Number("0"), "self": false, "security_groups": []any{"sg-1"}},
	}
	_, cand, err := Transition(decodeT(t, m))
	if err != nil {
		t.Fatalf("Transition: %v", err)
	}
	sg, _ := factsOf(cand, "aws_security_group.web")
	if len(sg.Network.Ingress) != 3 {
		t.Fatalf("ingress %+v", sg.Network.Ingress)
	}
	r0, r1, r2 := sg.Network.Ingress[0], sg.Network.Ingress[1], sg.Network.Ingress[2]
	if r0.Sources.Status != StatusUnsupported || r0.Sources.Value != nil {
		t.Errorf("CIDR outside the grammar: %+v, want unsupported without value", r0.Sources)
	}
	if r0.Ports.Status != StatusUnsupported {
		t.Errorf("float port: %+v, want unsupported", r0.Ports)
	}
	if r1.Protocol.Status != StatusUnsupported || r1.Protocol.Value != "" {
		t.Errorf("protocol outside the grammar: %+v, want unsupported without value", r1.Protocol)
	}
	if r1.Self.Status != StatusKnown || !r1.Self.Value {
		t.Errorf("self %+v", r1.Self)
	}
	if r2.Protocol.Value != "all" || r2.Ports.Low != 0 || r2.Ports.High != 65535 || r2.SourceGroup.Address != "aws_security_group.web" {
		t.Errorf("all protocols from a group: %+v", r2)
	}
	if r2.Sources.Status != StatusAbsent {
		t.Errorf("empty CIDR list: %+v, want absent", r2.Sources)
	}
	vm, _ := factsOf(cand, "aws_instance.web")
	if vm.Network.PublicIP.Status != StatusUnknown || vm.Network.PublicIP.Status.Known() {
		t.Errorf("unknown public IP %+v", vm.Network.PublicIP)
	}
	sub, _ := factsOf(cand, "aws_subnet.a")
	if sub.Network.RouteTable.Status != StatusAbsent {
		t.Errorf("absent reference %+v", sub.Network.RouteTable)
	}
	if StatusStale.Known() || !StatusStale.Free() || !StatusUnknown.Free() || StatusKnown.Free() || StatusAbsent.Free() || StatusUnsupported.Free() {
		t.Error("stale and unknown are free, the others are not")
	}
	// Stale is never produced.
	walkStatuses(t, cand, func(s Status) {
		if s == StatusStale || s == 0 {
			t.Errorf("status %d produced", s)
		}
	})
}

// walkStatuses calls f on every status of the network facts of s.
func walkStatuses(t *testing.T, s Snapshot, f func(Status)) {
	t.Helper()
	for _, r := range s.Resources {
		if r.Network == nil {
			continue
		}
		n := r.Network
		for _, st := range []Status{
			n.VPC.Status, n.Subnet.Status, n.RouteTable.Status, n.SecurityGroup.Status, n.SubnetGroup.Status,
			n.Instance.Status, n.Gateway.Status, n.SecurityGroups.Status, n.Subnets.Status, n.PublicIP.Status, n.PublicOnLaunch.Status,
			n.RoutesStatus, n.IngressStatus,
		} {
			f(st)
		}
		for _, rt := range n.Routes {
			f(rt.Destination.Status)
			f(rt.Target.Status)
		}
		for _, ru := range n.Ingress {
			for _, st := range []Status{ru.Protocol.Status, ru.Ports.Status, ru.Sources.Status, ru.SourceGroup.Status, ru.Self.Status} {
				f(st)
			}
		}
	}
}
