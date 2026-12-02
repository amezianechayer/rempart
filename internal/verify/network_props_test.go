package verify

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"pgregory.net/rapid"

	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
)

// Properties of the lowering (ADR 0017 D4, cycle 3 of
// docs/plans/M3P-P2a-formal-model.md).

func pick[T any](t *rapid.T, label string, xs ...T) T {
	return xs[rapid.IntRange(0, len(xs)-1).Draw(t, label)]
}

func drawRef(t *rapid.T, label string, addrs ...string) plan.Ref {
	switch rapid.IntRange(0, 2).Draw(t, label+"_status") {
	case 0:
		return uref()
	case 1:
		return plan.Ref{Status: plan.StatusAbsent}
	}
	return kref(pick(t, label, addrs...))
}

func drawBool(t *rapid.T, label string) plan.Bool {
	return pick(t, label, kbool(true), kbool(false), plan.Bool{Status: plan.StatusUnknown}, plan.Bool{Status: plan.StatusAbsent})
}

func drawPrefixes(t *rapid.T, label string) plan.Prefixes {
	return pick(t, label, pfx("0.0.0.0/0"), pfx("203.0.113.0/24"), pfx("10.0.0.0/8"), pfx("1.0.0.0/8", "10.1.0.0/16"),
		plan.Prefixes{Status: plan.StatusUnknown}, plan.Prefixes{Status: plan.StatusAbsent})
}

func drawRule(t *rapid.T, label string, groups []string) plan.Rule {
	r := plan.Rule{
		Protocol:    pick(t, label+"_proto", plan.Text{Status: plan.StatusKnown, Value: "tcp"}, plan.Text{Status: plan.StatusKnown, Value: "all"}, plan.Text{Status: plan.StatusUnknown}),
		Sources:     drawPrefixes(t, label+"_src"),
		SourceGroup: drawRef(t, label+"_sg", groups...),
		Self:        drawBool(t, label+"_self"),
	}
	low := rapid.IntRange(0, 100).Draw(t, label+"_low")
	r.Ports = pick(t, label+"_ports", plan.Ports{Status: plan.StatusKnown, Low: low, High: low + rapid.IntRange(0, 10).Draw(t, label+"_span")}, plan.Ports{Status: plan.StatusUnknown})
	return r
}

// drawSnapshot draws a small snapshot of every modeled network type, with
// known, unknown and absent facts.
func drawSnapshot(t *rapid.T) plan.Snapshot {
	vpcs := []string{"aws_vpc.v0", "aws_vpc.v1"}
	subnets := []string{"aws_subnet.s0", "aws_subnet.s1", "aws_subnet.s2"}
	tables := []string{"aws_route_table.t0", "aws_route_table.t1"}
	groups := []string{"aws_security_group.g0", "aws_security_group.g1", "aws_security_group.g2"}
	var rs []plan.ResourceFacts
	for _, v := range vpcs {
		rs = append(rs, node(v, "aws_vpc", nil))
	}
	for i, s := range subnets {
		rs = append(rs, node(s, "aws_subnet", func(n *plan.NetworkFacts) {
			n.VPC, n.PublicOnLaunch = drawRef(t, "subnet_vpc"+strconv.Itoa(i), vpcs...), drawBool(t, "subnet_pub"+strconv.Itoa(i))
		}))
	}
	rs = append(rs, node("aws_internet_gateway.gw", "aws_internet_gateway", func(n *plan.NetworkFacts) { n.VPC = drawRef(t, "igw_vpc", vpcs...) }))
	for i, tb := range tables {
		rs = append(rs, node(tb, "aws_route_table", func(n *plan.NetworkFacts) {
			n.VPC = drawRef(t, "table_vpc"+strconv.Itoa(i), vpcs...)
			n.RoutesStatus = pick(t, "routes_status"+strconv.Itoa(i), plan.StatusKnown, plan.StatusUnknown)
			if n.RoutesStatus == plan.StatusKnown {
				n.Routes = []plan.Route{{Destination: drawPrefixes(t, "dest"+strconv.Itoa(i)), Target: drawRef(t, "target"+strconv.Itoa(i), "aws_internet_gateway.gw")}}
			}
		}))
	}
	for i := range rapid.IntRange(0, 3).Draw(t, "associations") {
		rs = append(rs, node("aws_route_table_association.a"+strconv.Itoa(i), "aws_route_table_association", func(n *plan.NetworkFacts) {
			n.Subnet, n.RouteTable = drawRef(t, "assoc_subnet"+strconv.Itoa(i), subnets...), drawRef(t, "assoc_table"+strconv.Itoa(i), tables...)
		}))
	}
	if rapid.Bool().Draw(t, "main") {
		rs = append(rs, node("aws_main_route_table_association.m", "aws_main_route_table_association", func(n *plan.NetworkFacts) {
			n.VPC, n.RouteTable = drawRef(t, "main_vpc", vpcs...), drawRef(t, "main_table", tables...)
		}))
	}
	for i, g := range groups {
		rs = append(rs, node(g, "aws_security_group", func(n *plan.NetworkFacts) {
			n.VPC = drawRef(t, "group_vpc"+strconv.Itoa(i), vpcs...)
			n.IngressStatus = pick(t, "ingress_status"+strconv.Itoa(i), plan.StatusKnown, plan.StatusKnown, plan.StatusUnknown)
			if n.IngressStatus == plan.StatusKnown {
				for j := range rapid.IntRange(0, 2).Draw(t, "rules"+strconv.Itoa(i)) {
					n.Ingress = append(n.Ingress, drawRule(t, "rule"+strconv.Itoa(i)+"_"+strconv.Itoa(j), groups))
				}
			}
		}))
	}
	for i := range rapid.IntRange(1, 4).Draw(t, "instances") {
		rs = append(rs, node("aws_instance.i"+strconv.Itoa(i), "aws_instance", func(n *plan.NetworkFacts) {
			n.Subnet, n.PublicIP = drawRef(t, "inst_subnet"+strconv.Itoa(i), subnets...), drawBool(t, "inst_pub"+strconv.Itoa(i))
			n.SecurityGroups = pick(t, "inst_groups"+strconv.Itoa(i), krefs(groups[0]), krefs(groups[1], groups[2]),
				plan.Refs{Status: plan.StatusUnknown, Addresses: []string{groups[2]}}, plan.Refs{Status: plan.StatusAbsent})
		}))
	}
	if rapid.Bool().Draw(t, "eip") {
		rs = append(rs, node("aws_eip.e", "aws_eip", func(n *plan.NetworkFacts) { n.Instance = drawRef(t, "eip_instance", "aws_instance.i0") }))
	}
	return snap(rs...)
}

func hopsOf(t *rapid.T, m reach.Model) []reach.Hop {
	res, err := reach.Compute(m, reach.DefaultLimits)
	if err != nil {
		t.Fatalf("reach.Compute: %v", err)
	}
	return res.Hops
}

// covers reports whether the hops of after permit every flow of before:
// every port range of a hop, from every source of it, is permitted by one
// hop of the same triple (reach may give a triple several hops: one from
// the whole world, one from listed sources).
func covers(before, after []reach.Hop) bool {
	for _, b := range before {
		same := slices.DeleteFunc(slices.Clone(after), func(a reach.Hop) bool { return a.Src != b.Src || a.Dst != b.Dst || a.Proto != b.Proto })
		for _, r := range b.Ports {
			portsOK := func(a reach.Hop) bool {
				return slices.ContainsFunc(a.Ports, func(x reach.PortRange) bool { return x.From <= r.From && r.To <= x.To })
			}
			if b.Src != reach.Internet {
				if !slices.ContainsFunc(same, portsOK) {
					return false
				}
				continue
			}
			if b.World {
				if !slices.ContainsFunc(same, func(a reach.Hop) bool { return a.World && portsOK(a) }) {
					return false
				}
				continue
			}
			for _, p := range b.Sources {
				ok := slices.ContainsFunc(same, func(a reach.Hop) bool {
					return portsOK(a) && (a.World || slices.ContainsFunc(a.Sources, func(q netip.Prefix) bool { return q.Bits() <= p.Bits() && q.Contains(p.Addr()) }))
				})
				if !ok {
					return false
				}
			}
		}
	}
	return true
}

// TestLoweringMonotone proves D4 of ADR 0017 (rapid): setting an unknown
// atom to true, or adding an open inbound rule, removes no hop; the model at
// its widest (Concrete) covers every assignment.
func TestLoweringMonotone(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		s := drawSnapshot(t)
		n, err := LowerNetwork(s)
		if err != nil {
			t.Fatalf("LowerNetwork: %v", err)
		}
		assign := map[string]bool{}
		for _, a := range n.Atoms {
			assign[a.ID] = rapid.Bool().Draw(t, "atom")
		}
		base := hopsOf(t, n.Under(assign))
		if len(n.Atoms) > 0 {
			a := n.Atoms[rapid.IntRange(0, len(n.Atoms)-1).Draw(t, "flip")].ID
			more := maps(assign)
			more[a] = true
			if !covers(base, hopsOf(t, n.Under(more))) {
				t.Fatalf("setting %s to true removed a hop", a)
			}
		}
		widest := hopsOf(t, n.Concrete())
		if !covers(base, widest) {
			t.Fatalf("Concrete does not cover an assignment:\nassignment hops %+v\nwidest hops %+v", base, widest)
		}
		// An open rule added to a group removes no hop of the widest model.
		g := rapid.IntRange(0, 2).Draw(t, "open_group")
		open := plan.Snapshot{Side: s.Side, Resources: slices.Clone(s.Resources)}
		for i, r := range open.Resources {
			if r.Address == "aws_security_group.g"+strconv.Itoa(g) && r.Network.IngressStatus == plan.StatusKnown {
				nf := *r.Network
				nf.Ingress = append(slices.Clone(nf.Ingress), plan.Rule{
					Protocol: plan.Text{Status: plan.StatusKnown, Value: "all"}, Ports: plan.Ports{Status: plan.StatusKnown, Low: 0, High: 65535},
					Sources: pfx("0.0.0.0/0"), SourceGroup: plan.Ref{Status: plan.StatusAbsent}, Self: kbool(true),
				})
				open.Resources[i].Network = &nf
			}
		}
		wider, err := LowerNetwork(open)
		if err != nil {
			t.Fatalf("LowerNetwork with an open rule: %v", err)
		}
		if !covers(widest, hopsOf(t, wider.Concrete())) {
			t.Fatal("an open rule removed a hop")
		}
	})
}

func maps(m map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// iacPlan: a VPC routed to an internet gateway, a public instance, its
// group open by an inline rule, and two separate rules on the same group.
func iacPlan(t *testing.T) plan.Plan {
	t.Helper()
	res := func(typ, name string, after map[string]any) map[string]any {
		return map[string]any{
			"address": typ + "." + name, "mode": "managed", "type": typ, "name": name, "provider_name": "registry.opentofu.org/hashicorp/aws",
			"change": map[string]any{"actions": []string{"create"}, "before": nil, "after": after, "after_unknown": map[string]any{}},
		}
	}
	ingress := map[string]any{
		"cidr_blocks": []any{"0.0.0.0/0"}, "ipv6_cidr_blocks": []any{}, "prefix_list_ids": []any{}, "security_groups": []any{},
		"self": false, "protocol": "tcp", "from_port": 443, "to_port": 443, "description": "",
	}
	doc := map[string]any{
		"format_version": "1.2", "terraform_version": "1.13.2",
		"resource_changes": []any{
			res("aws_vpc", "main", map[string]any{"id": "vpc-1", "cidr_block": "10.0.0.0/16"}),
			res("aws_subnet", "pub", map[string]any{"id": "subnet-1", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "map_public_ip_on_launch": false}),
			res("aws_internet_gateway", "gw", map[string]any{"id": "igw-1", "vpc_id": "vpc-1"}),
			res("aws_route_table", "pub", map[string]any{"id": "rtb-1", "vpc_id": "vpc-1", "route": []any{map[string]any{"cidr_block": "0.0.0.0/0", "ipv6_cidr_block": "", "gateway_id": "igw-1"}}}),
			res("aws_route_table_association", "pub", map[string]any{"id": "rtbassoc-1", "subnet_id": "subnet-1", "route_table_id": "rtb-1"}),
			res("aws_security_group", "web", map[string]any{"id": "sg-1", "vpc_id": "vpc-1", "name": "web", "ingress": []any{ingress}}),
			res("aws_vpc_security_group_ingress_rule", "low", map[string]any{"security_group_id": "sg-1", "cidr_ipv4": "0.0.0.0/1", "ip_protocol": "tcp", "from_port": 80, "to_port": 80}),
			res("aws_vpc_security_group_ingress_rule", "high", map[string]any{"security_group_id": "sg-1", "cidr_ipv4": "128.0.0.0/1", "ip_protocol": "tcp", "from_port": 80, "to_port": 80}),
			res("aws_instance", "web", map[string]any{"id": "i-1", "subnet_id": "subnet-1", "vpc_security_group_ids": []any{"sg-1"}, "associate_public_ip_address": true}),
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return p
}

// TestIaCInternetImpliesFormalSource proves D4 of ADR 0017: every inbound
// rule IaCInput marks internet (a pattern: a wide public source) is, when it
// protects a public routed instance, a rule from internet in the lowering
// whose sources contain its public prefixes: the pattern is included in the
// formal definition, never the other way round.
func TestIaCInternetImpliesFormalSource(t *testing.T) {
	p := iacPlan(t)
	in, err := policy.NewIaCInput(p, policy.IaCContext{ExposedLBSecurityGroups: []string{}, APISources: []string{}, RequiredTags: []string{}})
	if err != nil {
		t.Fatalf("NewIaCInput: %v", err)
	}
	_, cand, err := plan.Transition(p)
	if err != nil {
		t.Fatal(err)
	}
	n := lower(t, cand)
	checked := 0
	for _, r := range in.Resources {
		for _, ru := range r.Ingress {
			if !ru.Internet {
				continue
			}
			checked++
			var public []netip.Prefix
			for _, c := range ru.CIDRs {
				if q := netip.MustParsePrefix(c); q.Addr().Is4() && plan.PublicPrefix(q) {
					public = append(public, q)
				}
			}
			found := slices.ContainsFunc(n.Rules, func(g GuardedRule) bool {
				fromHere := slices.ContainsFunc(g.Because, func(pv plan.Provenance) bool { return pv.Address == r.Address })
				return g.Line == LineN1 && g.Rule.Src == reach.Internet && g.Rule.Dst == "aws_instance.web" && fromHere &&
					!slices.ContainsFunc(public, func(q netip.Prefix) bool { return !slices.Contains(g.Rule.Sources, q) })
			})
			if !found {
				t.Errorf("%s: internet rule %+v without a formal rule from internet containing %v", r.Address, ru, public)
			}
		}
	}
	if checked != 3 {
		t.Errorf("%d internet rules checked, want 3 (inline, low half, high half)", checked)
	}
}
