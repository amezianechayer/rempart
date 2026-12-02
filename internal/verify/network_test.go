package verify

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/plan"
)

// Network lowering (ADR 0017 D4, cycle 3 of
// docs/plans/M3P-P2a-formal-model.md).

func kref(addr string) plan.Ref { return plan.Ref{Status: plan.StatusKnown, Address: addr} }
func uref() plan.Ref            { return plan.Ref{Status: plan.StatusUnknown} }
func krefs(a ...string) plan.Refs {
	return plan.Refs{Status: plan.StatusKnown, Addresses: a}
}
func kbool(v bool) plan.Bool { return plan.Bool{Status: plan.StatusKnown, Value: v} }
func pfx(s ...string) plan.Prefixes {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return plan.Prefixes{Status: plan.StatusKnown, Value: out}
}

func blank() *plan.NetworkFacts {
	a := plan.Ref{Status: plan.StatusAbsent}
	return &plan.NetworkFacts{
		VPC: a, Subnet: a, RouteTable: a, SecurityGroup: a, SubnetGroup: a, Instance: a, Gateway: a,
		SecurityGroups: plan.Refs{Status: plan.StatusAbsent}, Subnets: plan.Refs{Status: plan.StatusAbsent},
		PublicIP: plan.Bool{Status: plan.StatusAbsent}, PublicOnLaunch: plan.Bool{Status: plan.StatusAbsent},
		RoutesStatus: plan.StatusAbsent, IngressStatus: plan.StatusAbsent,
	}
}

func node(addr, typ string, set func(n *plan.NetworkFacts)) plan.ResourceFacts {
	n := blank()
	if set != nil {
		set(n)
	}
	c, _ := plan.TypeClassOf(typ)
	return plan.ResourceFacts{Address: addr, Type: typ, Class: c, Tags: plan.Tags{Status: plan.StatusAbsent}, Network: n}
}

func other(addr, typ string) plan.ResourceFacts {
	c, _ := plan.TypeClassOf(typ)
	return plan.ResourceFacts{Address: addr, Type: typ, Class: c, Tags: plan.Tags{Status: plan.StatusAbsent}}
}

func tcpRule(port int, src plan.Prefixes) plan.Rule {
	a := plan.Ref{Status: plan.StatusAbsent}
	return plan.Rule{
		Protocol: plan.Text{Status: plan.StatusKnown, Value: "tcp"},
		Ports:    plan.Ports{Status: plan.StatusKnown, Low: port, High: port},
		Sources:  src, SourceGroup: a, Self: kbool(false),
	}
}

// publicVPC is a VPC with an internet gateway, a subnet and a table routed
// to it through an explicit association, and a group open on 22 to the
// Internet.
func publicVPC(v string) []plan.ResourceFacts {
	return []plan.ResourceFacts{
		node("aws_vpc."+v, "aws_vpc", nil),
		node("aws_subnet."+v, "aws_subnet", func(n *plan.NetworkFacts) { n.VPC = kref("aws_vpc." + v); n.PublicOnLaunch = kbool(false) }),
		node("aws_internet_gateway."+v, "aws_internet_gateway", func(n *plan.NetworkFacts) { n.VPC = kref("aws_vpc." + v) }),
		node("aws_route_table."+v, "aws_route_table", func(n *plan.NetworkFacts) {
			n.VPC = kref("aws_vpc." + v)
			n.Routes, n.RoutesStatus = []plan.Route{{Destination: pfx("0.0.0.0/0"), Target: kref("aws_internet_gateway." + v)}}, plan.StatusKnown
		}),
		node("aws_route_table_association."+v, "aws_route_table_association", func(n *plan.NetworkFacts) {
			n.Subnet, n.RouteTable = kref("aws_subnet."+v), kref("aws_route_table."+v)
		}),
		node("aws_security_group."+v, "aws_security_group", func(n *plan.NetworkFacts) {
			n.VPC = kref("aws_vpc." + v)
			n.Ingress, n.IngressStatus = []plan.Rule{tcpRule(22, pfx("0.0.0.0/0"))}, plan.StatusKnown
		}),
	}
}

func instance(addr, subnet, group string, public plan.Bool) plan.ResourceFacts {
	return node(addr, "aws_instance", func(n *plan.NetworkFacts) {
		n.Subnet, n.SecurityGroups, n.PublicIP = kref(subnet), krefs(group), public
	})
}

func snap(rs ...plan.ResourceFacts) plan.Snapshot {
	slices.SortFunc(rs, func(a, b plan.ResourceFacts) int {
		switch {
		case a.Address < b.Address:
			return -1
		case a.Address > b.Address:
			return 1
		}
		return 0
	})
	return plan.Snapshot{Side: plan.SideCandidate, Resources: rs}
}

func lower(t *testing.T, s plan.Snapshot) Network {
	t.Helper()
	n, err := LowerNetwork(s)
	if err != nil {
		t.Fatalf("LowerNetwork: %v", err)
	}
	return n
}

// rulesTo returns the guarded rules of n towards dst.
func rulesTo(n Network, dst string) []GuardedRule {
	var out []GuardedRule
	for _, r := range n.Rules {
		if r.Rule.Dst == dst {
			out = append(out, r)
		}
	}
	return out
}

func exposed(t *testing.T, m reach.Model, target string) bool {
	t.Helper()
	res, err := reach.Compute(m, reach.DefaultLimits)
	if err != nil {
		t.Fatalf("reach.Compute: %v", err)
	}
	for _, h := range res.Hops {
		if h.Src == reach.Internet && h.Dst == target {
			return true
		}
	}
	return false
}

// TestLoweringTableClosed proves D4 of ADR 0017: the lowering is a closed
// table of four lines (N1 instance, N2 database, N3 source group, N4 private
// source in the same VPC), every rule it produces is an allow guarded by
// positive atoms with its provenance, the effective route table is the
// explicit association, else the main table, and an unresolved association
// leaves the route atom free; constructions outside the model are listed,
// never simplified silently.
func TestLoweringTableClosed(t *testing.T) {
	lines := map[Line]bool{}
	record := func(n Network) {
		for _, r := range n.Rules {
			lines[r.Line] = true
			if !slices.Contains([]Line{LineN1, LineN2, LineN3, LineN4}, r.Line) || r.Rule.Action != reach.Allow {
				t.Errorf("rule %+v outside the table", r)
			}
			if !slices.IsSorted(r.Guard) || len(r.Because) == 0 {
				t.Errorf("rule %+v: guard unsorted or without provenance", r)
			}
		}
	}

	t.Run("N1_explicit_association", func(t *testing.T) {
		s := snap(append(publicVPC("a"), instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(true)))...)
		n := lower(t, s)
		record(n)
		got := rulesTo(n, "aws_instance.web")
		if len(got) != 1 || got[0].Line != LineN1 || got[0].Rule.Src != reach.Internet || got[0].Rule.Proto != reach.TCP ||
			got[0].Rule.Ports != (reach.PortRange{From: 22, To: 22}) || len(got[0].Guard) != 0 ||
			!slices.Equal(got[0].Rule.Sources, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) {
			t.Fatalf("rules %+v, want one unguarded N1 rule on tcp/22 from 0.0.0.0/0", got)
		}
		if !exposed(t, n.Concrete(), "aws_instance.web") {
			t.Error("not exposed in the concrete model")
		}
	})

	t.Run("N1_private_ip_not_exposed", func(t *testing.T) {
		s := snap(append(publicVPC("a"), instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(false)))...)
		if got := rulesTo(lower(t, s), "aws_instance.web"); len(got) != 0 {
			t.Errorf("rules %+v, want none without a public IP", got)
		}
	})

	t.Run("N1_elastic_ip", func(t *testing.T) {
		rs := append(publicVPC("a"), instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(false)),
			node("aws_eip.web", "aws_eip", func(n *plan.NetworkFacts) { n.Instance = kref("aws_instance.web") }))
		if got := rulesTo(lower(t, snap(rs...)), "aws_instance.web"); len(got) != 1 || len(got[0].Guard) != 0 {
			t.Errorf("rules %+v, want one N1 rule through the elastic IP", got)
		}
	})

	t.Run("N1_main_table", func(t *testing.T) {
		rs := slices.DeleteFunc(publicVPC("a"), func(r plan.ResourceFacts) bool { return r.Type == "aws_route_table_association" })
		rs = append(rs, node("aws_main_route_table_association.a", "aws_main_route_table_association", func(n *plan.NetworkFacts) {
			n.VPC, n.RouteTable = kref("aws_vpc.a"), kref("aws_route_table.a")
		}), instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(true)))
		if got := rulesTo(lower(t, snap(rs...)), "aws_instance.web"); len(got) != 1 || len(got[0].Guard) != 0 {
			t.Errorf("rules %+v, want one N1 rule through the main table", got)
		}
	})

	t.Run("N1_explicit_private_table_wins_over_main", func(t *testing.T) {
		rs := slices.DeleteFunc(publicVPC("a"), func(r plan.ResourceFacts) bool { return r.Type == "aws_route_table_association" })
		rs = append(rs,
			node("aws_main_route_table_association.a", "aws_main_route_table_association", func(n *plan.NetworkFacts) {
				n.VPC, n.RouteTable = kref("aws_vpc.a"), kref("aws_route_table.a")
			}),
			node("aws_route_table.private", "aws_route_table", func(n *plan.NetworkFacts) {
				n.VPC, n.Routes, n.RoutesStatus = kref("aws_vpc.a"), nil, plan.StatusKnown
			}),
			node("aws_route_table_association.private", "aws_route_table_association", func(n *plan.NetworkFacts) {
				n.Subnet, n.RouteTable = kref("aws_subnet.a"), kref("aws_route_table.private")
			}),
			instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(true)))
		if got := rulesTo(lower(t, snap(rs...)), "aws_instance.web"); len(got) != 0 {
			t.Errorf("rules %+v, want none: the explicit association to a private table wins", got)
		}
	})

	t.Run("N1_unknown_association_is_free", func(t *testing.T) {
		rs := slices.DeleteFunc(publicVPC("a"), func(r plan.ResourceFacts) bool { return r.Type == "aws_route_table_association" })
		rs = append(rs, node("aws_route_table_association.x", "aws_route_table_association", func(n *plan.NetworkFacts) {
			n.Subnet, n.RouteTable = uref(), kref("aws_route_table.a")
		}), instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(true)))
		n := lower(t, snap(rs...))
		record(n)
		got := rulesTo(n, "aws_instance.web")
		if len(got) == 0 || len(got[0].Guard) == 0 {
			t.Fatalf("rules %+v, want an N1 rule guarded by a free atom", got)
		}
		if exposed(t, n.Under(map[string]bool{}), "aws_instance.web") || !exposed(t, n.Concrete(), "aws_instance.web") {
			t.Error("free atom: exposed only when it is true")
		}
		for _, id := range got[0].Guard {
			if !slices.ContainsFunc(n.Atoms, func(a Atom) bool { return a.ID == id && a.From.Address != "" }) {
				t.Errorf("atom %q without provenance", id)
			}
		}
	})

	t.Run("N1_unresolved_main_table_is_free", func(t *testing.T) {
		rs := slices.DeleteFunc(publicVPC("a"), func(r plan.ResourceFacts) bool { return r.Type == "aws_route_table_association" })
		rs = append(rs, instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(true)))
		got := rulesTo(lower(t, snap(rs...)), "aws_instance.web")
		if len(got) != 1 || len(got[0].Guard) == 0 {
			t.Errorf("rules %+v, want one N1 rule guarded by the free route atom", got)
		}
	})

	t.Run("N1_unknown_public_ip", func(t *testing.T) {
		s := snap(append(publicVPC("a"), instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", plan.Bool{Status: plan.StatusUnknown}))...)
		got := rulesTo(lower(t, s), "aws_instance.web")
		if len(got) != 1 || len(got[0].Guard) != 1 {
			t.Errorf("rules %+v, want one N1 rule guarded by the public IP atom", got)
		}
	})

	t.Run("N2_database", func(t *testing.T) {
		rs := append(publicVPC("a"),
			node("aws_db_subnet_group.a", "aws_db_subnet_group", func(n *plan.NetworkFacts) { n.Subnets = krefs("aws_subnet.a") }),
			node("aws_db_instance.orders", "aws_db_instance", func(n *plan.NetworkFacts) {
				n.SubnetGroup, n.SecurityGroups, n.PublicIP = kref("aws_db_subnet_group.a"), krefs("aws_security_group.a"), kbool(true)
			}))
		n := lower(t, snap(rs...))
		record(n)
		got := rulesTo(n, "aws_db_instance.orders")
		if len(got) != 1 || got[0].Line != LineN2 || len(got[0].Guard) != 0 {
			t.Errorf("rules %+v, want one N2 rule", got)
		}
	})

	t.Run("N3_source_group_and_N4_same_vpc_only", func(t *testing.T) {
		rs := append(publicVPC("a"), publicVPC("b")...)
		rs = append(rs,
			node("aws_security_group.app", "aws_security_group", func(n *plan.NetworkFacts) {
				n.VPC = kref("aws_vpc.a")
				from := tcpRule(5432, plan.Prefixes{Status: plan.StatusAbsent})
				from.SourceGroup = kref("aws_security_group.a")
				n.Ingress, n.IngressStatus = []plan.Rule{from, tcpRule(8080, pfx("10.0.0.0/8"))}, plan.StatusKnown
			}),
			node("aws_security_group.appb", "aws_security_group", func(n *plan.NetworkFacts) {
				n.VPC = kref("aws_vpc.b")
				n.Ingress, n.IngressStatus = []plan.Rule{tcpRule(8080, pfx("10.0.0.0/8"))}, plan.StatusKnown
			}),
			instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(false)),
			instance("aws_instance.app", "aws_subnet.a", "aws_security_group.app", kbool(false)),
			instance("aws_instance.webb", "aws_subnet.b", "aws_security_group.b", kbool(false)),
			instance("aws_instance.appb", "aws_subnet.b", "aws_security_group.appb", kbool(false)))
		n := lower(t, snap(rs...))
		record(n)
		var n3, n4 []string
		for _, r := range rulesTo(n, "aws_instance.app") {
			switch r.Line {
			case LineN3:
				n3 = append(n3, r.Rule.Src)
			case LineN4:
				n4 = append(n4, r.Rule.Src)
			}
		}
		slices.Sort(n4)
		if !slices.Equal(n3, []string{"aws_instance.web"}) || !slices.Equal(n4, []string{"aws_instance.web"}) {
			t.Errorf("into app: N3 from %q, N4 from %q; want web for both (same VPC only, no self loop)", n3, n4)
		}
		for _, r := range rulesTo(n, "aws_instance.appb") {
			if r.Rule.Src == "aws_instance.web" || r.Rule.Src == "aws_instance.app" {
				t.Errorf("rule %+v crosses VPCs", r)
			}
		}
	})

	t.Run("coverage", func(t *testing.T) {
		rs := append(publicVPC("a"), instance("aws_instance.web", "aws_subnet.a", "aws_security_group.a", kbool(true)),
			other("aws_network_acl.a", "aws_network_acl"), other("aws_lb.front", "aws_lb"), other("aws_future_thing.x", "aws_future_thing"),
			node("aws_security_group.v6", "aws_security_group", func(n *plan.NetworkFacts) {
				r := tcpRule(443, pfx("::/0"))
				r.IPv6 = true
				n.VPC, n.Ingress, n.IngressStatus = kref("aws_vpc.a"), []plan.Rule{r}, plan.StatusKnown
			}))
		n := lower(t, snap(rs...))
		restrictive := gapAddresses(n.Coverage.Restrictive)
		additive := gapAddresses(n.Coverage.Additive)
		if !slices.Equal(restrictive, []string{"aws_future_thing.x", "aws_network_acl.a"}) {
			t.Errorf("restrictive %q", restrictive)
		}
		if !slices.Equal(additive, []string{"aws_lb.front", "aws_security_group.v6"}) {
			t.Errorf("additive %q", additive)
		}
		for _, g := range append(n.Coverage.Restrictive, n.Coverage.Additive...) {
			if g.Reason == "" {
				t.Errorf("gap %+v without reason", g)
			}
		}
	})

	for _, l := range []Line{LineN1, LineN2, LineN3, LineN4} {
		if !lines[l] {
			t.Errorf("line %s never exercised", l)
		}
	}
}

func gapAddresses(gs []Gap) []string {
	var out []string
	for _, g := range gs {
		out = append(out, g.Address)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
