package verify

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/plan"
)

// Network lowering (ADR 0017 D4): the facts of a snapshot become reach
// rules guarded by conjunctions of atoms. A fact known true is kept as
// provenance, a fact known false removes the rule, an unknown fact is a free
// atom; a disjunction is several rules. Every guard is positive and no deny
// is produced: setting an atom to true never removes a hop (D3 of ADR 0010).

// Line is a line of the closed lowering table.
type Line string

// Lines of the lowering table (D4).
const (
	LineN1 Line = "N1" // instance with a public IP, routed to an attached gateway
	LineN2 Line = "N2" // database publicly accessible, one subnet routed
	LineN3 Line = "N3" // rule whose source is a security group (or self)
	LineN4 Line = "N4" // rule with a private source: every node of the VPC
)

// Atom is a free fact of the plan: unknown at plan time.
type Atom struct {
	ID      string
	Meaning string
	From    plan.Provenance
}

// GuardedRule is a reach rule and the conjunction of free atoms it needs;
// Because lists the known facts it rests on.
type GuardedRule struct {
	Line    Line
	Rule    reach.Rule
	Guard   []string
	Because []plan.Provenance
}

// Gap is a construction outside the model.
type Gap struct {
	Address string
	Class   plan.TypeClass
	Reason  string
}

// Coverage lists the constructions outside the model: restrictive ones make
// a network invariant unsupported, additive ones leave a proven violation
// standing (D7).
type Coverage struct {
	Restrictive []Gap
	Additive    []Gap
}

// Network is the lowering of a snapshot.
type Network struct {
	Nodes    []string
	Rules    []GuardedRule
	Atoms    []Atom
	Coverage Coverage
}

// maxLoweredRules bounds the lowering (the bound of reach.DefaultLimits).
const maxLoweredRules = 50000

// ErrNetworkTooLarge: the lowering exceeds its bound. Never a partial model.
var ErrNetworkTooLarge = errors.New("verify: network too large for the lowering")

// cond is a conjunction of free atoms and the known facts it rests on.
type cond struct {
	atoms   []string
	because []plan.Provenance
}

func and(cs ...cond) cond {
	var out cond
	for _, c := range cs {
		out.atoms = append(out.atoms, c.atoms...)
		out.because = append(out.because, c.because...)
	}
	return out
}

// cross is the product of two lists of alternatives.
func cross(a, b []cond) []cond {
	var out []cond
	for _, x := range a {
		for _, y := range b {
			out = append(out, and(x, y))
		}
	}
	return out
}

type lowering struct {
	facts  map[string]plan.ResourceFacts
	byType map[string][]plan.ResourceFacts
	atoms  map[string]Atom
	gaps   map[Gap]bool
	nodes  []string
	rules  []GuardedRule
	err    error
}

func (lw *lowering) known(from plan.Provenance) cond { return cond{because: []plan.Provenance{from}} }

func (lw *lowering) free(meaning string, from plan.Provenance, extra ...string) cond {
	parts := append([]string{meaning, from.Address, from.Attr, string(from.Side)}, extra...)
	id := strings.Join(parts, "|")
	lw.atoms[id] = Atom{ID: id, Meaning: meaning, From: from}
	return cond{atoms: []string{id}}
}

func (lw *lowering) gap(addr string, class plan.TypeClass, reason string) {
	lw.gaps[Gap{Address: addr, Class: class, Reason: reason}] = true
}

// boolAlts: known true is one alternative, unknown a free one, else none.
func (lw *lowering) boolAlts(b plan.Bool, meaning string) []cond {
	switch {
	case b.Status.Known() && b.Value:
		return []cond{lw.known(b.From)}
	case b.Status.Free():
		return []cond{lw.free(meaning, b.From)}
	}
	return nil
}

// LowerNetwork lowers the network facts of a snapshot (lines N1 to N4).
func LowerNetwork(s plan.Snapshot) (Network, error) {
	lw := &lowering{facts: map[string]plan.ResourceFacts{}, byType: map[string][]plan.ResourceFacts{}, atoms: map[string]Atom{}, gaps: map[Gap]bool{}}
	for _, r := range s.Resources {
		r = withProvenance(r)
		lw.facts[r.Address] = r
		lw.byType[r.Type] = append(lw.byType[r.Type], r)
		lw.coverage(r)
		if r.Network != nil && (r.Type == "aws_instance" || r.Type == "aws_db_instance") {
			lw.nodes = append(lw.nodes, r.Address)
		}
	}
	slices.Sort(lw.nodes)
	for _, x := range lw.nodes {
		lw.into(x)
		if lw.err != nil {
			return Network{}, lw.err
		}
	}
	return lw.network(), nil
}

// withProvenance gives every network fact of r without provenance the
// address of r, so that no atom and no rule is ever without one.
func withProvenance(r plan.ResourceFacts) plan.ResourceFacts {
	if r.Network == nil {
		return r
	}
	n := *r.Network
	fill := func(p *plan.Provenance) {
		if p.Address == "" {
			p.Address = r.Address
		}
	}
	for _, p := range []*plan.Provenance{
		&n.VPC.From, &n.Subnet.From, &n.RouteTable.From, &n.SecurityGroup.From, &n.SubnetGroup.From, &n.Instance.From,
		&n.Gateway.From, &n.SecurityGroups.From, &n.Subnets.From, &n.PublicIP.From, &n.PublicOnLaunch.From,
	} {
		fill(p)
	}
	n.Routes = slices.Clone(n.Routes)
	for i := range n.Routes {
		fill(&n.Routes[i].Destination.From)
		fill(&n.Routes[i].Target.From)
	}
	n.Ingress = slices.Clone(n.Ingress)
	for i := range n.Ingress {
		ru := &n.Ingress[i]
		for _, p := range []*plan.Provenance{&ru.From, &ru.Protocol.From, &ru.Ports.From, &ru.Sources.From, &ru.SourceGroup.From, &ru.Self.From} {
			fill(p)
		}
	}
	r.Network = &n
	return r
}

// coverage records the constructions of r outside the model.
func (lw *lowering) coverage(r plan.ResourceFacts) {
	switch r.Class {
	case plan.ClassUnsupportedRestrictive:
		lw.gap(r.Address, r.Class, "restrictive construction outside the model")
		return
	case plan.ClassUnsupportedAdditive:
		lw.gap(r.Address, r.Class, "additive construction outside the model")
		return
	}
	n := r.Network
	if n == nil {
		return
	}
	add := func(reason string) { lw.gap(r.Address, plan.ClassUnsupportedAdditive, reason) }
	if len(n.Unread) > 0 {
		add("attribute outside the model")
	}
	if n.RoutesStatus == plan.StatusUnsupported || n.IngressStatus == plan.StatusUnsupported {
		add("value outside the grammar")
	}
	for _, ref := range []plan.Ref{n.VPC, n.Subnet, n.RouteTable, n.SecurityGroup, n.SubnetGroup, n.Instance, n.Gateway} {
		if ref.Status == plan.StatusUnsupported {
			add("reference outside the grammar")
		}
	}
	for _, refs := range []plan.Refs{n.SecurityGroups, n.Subnets} {
		if refs.Status == plan.StatusUnsupported {
			add("reference outside the grammar")
		}
	}
	for _, rt := range n.Routes {
		if rt.IPv6 || rt.Destination.Status == plan.StatusUnsupported || rt.Target.Status == plan.StatusUnsupported {
			add("IPv6 or unsupported route destination")
		}
	}
	for _, ru := range n.Ingress {
		if ru.IPv6 || ru.PrefixList {
			add("IPv6 or prefix list source")
		}
		for _, st := range []plan.Status{ru.Protocol.Status, ru.Ports.Status, ru.Sources.Status, ru.SourceGroup.Status, ru.Self.Status} {
			if st == plan.StatusUnsupported {
				add("value outside the grammar")
			}
		}
	}
}

func (lw *lowering) net(addr string) *plan.NetworkFacts {
	if f, ok := lw.facts[addr]; ok && f.Network != nil {
		return f.Network
	}
	return nil
}

// vpcOfSubnet is the VPC of a subnet (a free reference when unresolved).
func (lw *lowering) vpcOfSubnet(sub string) plan.Ref {
	if n := lw.net(sub); n != nil {
		return n.VPC
	}
	return plan.Ref{Status: plan.StatusUnknown, From: plan.Provenance{Address: sub}}
}

// subnetsOf are the subnets of a node: one for an instance, those of its
// subnet group for a database; ok false when they are unknown.
func (lw *lowering) subnetsOf(x string) ([]plan.Ref, cond, bool) {
	n := lw.net(x)
	switch lw.facts[x].Type {
	case "aws_instance":
		if n.Subnet.Status.Known() {
			return []plan.Ref{n.Subnet}, lw.known(n.Subnet.From), true
		}
		return nil, cond{}, false
	case "aws_db_instance":
		if !n.SubnetGroup.Status.Known() {
			return nil, cond{}, false
		}
		g := lw.net(n.SubnetGroup.Address)
		if g == nil || !g.Subnets.Status.Known() {
			return nil, cond{}, false
		}
		var out []plan.Ref
		for _, a := range g.Subnets.Addresses {
			out = append(out, plan.Ref{Status: plan.StatusKnown, Address: a, From: g.Subnets.From})
		}
		return out, and(lw.known(n.SubnetGroup.From), lw.known(g.Subnets.From)), true
	}
	return nil, cond{}, false
}

// sameVPC: the alternatives under which two nodes share a VPC.
func (lw *lowering) sameVPC(a, b string) []cond {
	va, ca, oka := lw.vpcsOf(a)
	vb, cb, okb := lw.vpcsOf(b)
	if !oka || !okb {
		return []cond{lw.free("same_vpc", plan.Provenance{Address: a}, b)}
	}
	var out []cond
	for i, x := range va {
		for j, y := range vb {
			switch {
			case x.Status.Known() && y.Status.Known():
				if x.Address == y.Address {
					out = append(out, and(ca[i], cb[j], lw.known(x.From), lw.known(y.From)))
				}
			default:
				out = append(out, and(ca[i], cb[j], lw.free("same_vpc", plan.Provenance{Address: a}, b)))
			}
		}
	}
	return out
}

func (lw *lowering) vpcsOf(x string) ([]plan.Ref, []cond, bool) {
	subs, c, ok := lw.subnetsOf(x)
	if !ok {
		return nil, nil, false
	}
	var refs []plan.Ref
	var cs []cond
	for _, s := range subs {
		refs = append(refs, lw.vpcOfSubnet(s.Address))
		cs = append(cs, c)
	}
	return refs, cs, true
}

// routed: the alternatives under which a subnet has, in its effective
// table, a route from a public destination to an internet gateway attached
// to its VPC.
func (lw *lowering) routed(sub plan.Ref) []cond {
	if !sub.Status.Known() {
		return []cond{lw.free("subnet_routed", sub.From)}
	}
	s := sub.Address
	vpc := lw.vpcOfSubnet(s)
	type table struct {
		ref plan.Ref
		c   cond
	}
	var tables []table
	explicit := false
	for _, a := range lw.byType["aws_route_table_association"] {
		n := a.Network
		switch {
		case n.Subnet.Status.Known() && n.Subnet.Address == s:
			explicit = true
			tables = append(tables, table{n.RouteTable, lw.known(n.Subnet.From)})
		case n.Subnet.Status.Free():
			tables = append(tables, table{n.RouteTable, lw.free("association_subnet", n.Subnet.From, s)})
		}
	}
	if !explicit {
		knownMain := false // a main table of the VPC established by known facts
		if vpc.Status.Known() {
			for _, m := range lw.byType["aws_main_route_table_association"] {
				n := m.Network
				switch {
				case n.VPC.Status.Known() && n.VPC.Address == vpc.Address:
					tables = append(tables, table{n.RouteTable, lw.known(n.VPC.From)})
					knownMain = knownMain || n.RouteTable.Status.Known()
				case n.VPC.Status.Free():
					tables = append(tables, table{n.RouteTable, lw.free("main_association_vpc", n.VPC.From, vpc.Address)})
				}
			}
			for _, d := range lw.byType["aws_default_route_table"] {
				n := d.Network
				switch {
				case n.VPC.Status.Known() && n.VPC.Address == vpc.Address:
					// A default table is the main table only when the VPC says
					// so (main_route_table_id, below).
					tables = append(tables, table{plan.Ref{Status: plan.StatusKnown, Address: d.Address, From: n.VPC.From}, lw.known(n.VPC.From)})
				case n.VPC.Status.Free():
					tables = append(tables, table{plan.Ref{Status: plan.StatusKnown, Address: d.Address, From: n.VPC.From}, lw.free("default_table_vpc", n.VPC.From, vpc.Address)})
				}
			}
			if v := lw.net(vpc.Address); v != nil {
				switch {
				case v.RouteTable.Status.Known():
					tables = append(tables, table{v.RouteTable, lw.known(v.RouteTable.From)})
					knownMain = true
				case v.RouteTable.Status.Free():
					// The main table of the VPC is outside the plan.
					knownMain = false
				}
			}
		}
		if !knownMain {
			// No known main table of the VPC: whatever free associations
			// say, the route atom stays free (review of M3P P2a).
			tables = append(tables, table{plan.Ref{Status: plan.StatusUnknown, From: sub.From}, cond{}})
		}
	}
	var out []cond
	for _, t := range tables {
		if !t.ref.Status.Known() {
			if t.ref.Status.Free() {
				out = append(out, and(t.c, lw.free("table_routed", t.ref.From, s)))
			}
			continue
		}
		for _, r := range lw.routesToGateway(t.ref.Address, vpc) {
			out = append(out, and(t.c, lw.known(t.ref.From), r))
		}
	}
	return out
}

// routesToGateway: the alternatives under which table has a route from a
// public destination to an internet gateway attached to vpc.
func (lw *lowering) routesToGateway(tbl string, vpc plan.Ref) []cond {
	t := lw.net(tbl)
	if t == nil {
		return []cond{lw.free("table_routed", plan.Provenance{Address: tbl})}
	}
	type route struct {
		rt plan.Route
		c  cond
	}
	var routes []route
	switch {
	case t.RoutesStatus == plan.StatusKnown:
		for _, rt := range t.Routes {
			routes = append(routes, route{rt, cond{}})
		}
	case t.RoutesStatus.Free():
		return []cond{lw.free("routes_unknown", plan.Provenance{Address: tbl, Attr: "route"})}
	}
	for _, r := range lw.byType["aws_route"] {
		n := r.Network
		for _, rt := range n.Routes {
			switch {
			case n.RouteTable.Status.Known() && n.RouteTable.Address == tbl:
				routes = append(routes, route{rt, lw.known(n.RouteTable.From)})
			case n.RouteTable.Status.Free():
				routes = append(routes, route{rt, lw.free("route_table", n.RouteTable.From, tbl)})
			}
		}
	}
	var out []cond
	for _, r := range routes {
		dest := lw.publicDestination(r.rt.Destination)
		if dest == nil || r.rt.IPv6 {
			continue
		}
		tg := r.rt.Target
		switch {
		case tg.Status.Free():
			out = append(out, and(r.c, *dest, lw.free("route_target", tg.From)))
		case tg.Status.Known():
			g := lw.net(tg.Address)
			if g == nil {
				continue
			}
			switch {
			case g.VPC.Status.Known() && vpc.Status.Known():
				if g.VPC.Address == vpc.Address {
					out = append(out, and(r.c, *dest, lw.known(tg.From), lw.known(g.VPC.From)))
				}
			case g.VPC.Status.Free() || vpc.Status.Free():
				out = append(out, and(r.c, *dest, lw.known(tg.From), lw.free("gateway_vpc", g.VPC.From, vpc.Address)))
			}
		}
	}
	return out
}

// publicDestination: a destination with a public IPv4 prefix (nil if none).
func (lw *lowering) publicDestination(d plan.Prefixes) *cond {
	switch {
	case d.Status.Free():
		c := lw.free("route_destination", d.From)
		return &c
	case d.Status.Known():
		for _, p := range d.Value {
			if p.Addr().Is4() && plan.PublicPrefix(p) {
				c := lw.known(d.From)
				return &c
			}
		}
	}
	return nil
}

// public: the alternatives under which a node has a public address.
func (lw *lowering) public(x string) []cond {
	n := lw.net(x)
	if lw.facts[x].Type == "aws_db_instance" {
		return lw.boolAlts(n.PublicIP, "public_ip")
	}
	out := lw.boolAlts(n.PublicIP, "public_ip")
	if n.PublicAddress.Status.Known() && n.PublicAddress.Value {
		out = append(out, lw.known(n.PublicAddress.From))
	}
	if n.PublicIP.Status == plan.StatusAbsent {
		if n.Subnet.Status.Known() {
			if s := lw.net(n.Subnet.Address); s != nil {
				out = append(out, lw.boolAlts(s.PublicOnLaunch, "public_on_launch")...)
			}
		} else if n.Subnet.Status.Free() {
			out = append(out, lw.free("public_on_launch", n.Subnet.From))
		}
	}
	for _, e := range lw.byType["aws_eip"] {
		ref := e.Network.Instance
		switch {
		case ref.Status.Known() && ref.Address == x:
			out = append(out, lw.known(ref.From))
		case ref.Status.Free():
			out = append(out, lw.free("eip_instance", ref.From, x))
		}
	}
	return out
}

// member: the alternatives under which node x is a member of group g.
func (lw *lowering) member(x, g string) []cond {
	refs := lw.net(x).SecurityGroups
	switch {
	case slices.Contains(refs.Addresses, g) && (refs.Status.Known() || refs.Status.Free()):
		return []cond{lw.known(refs.From)}
	case refs.Status.Free():
		return []cond{lw.free("member", refs.From, g)}
	}
	return nil
}

// groupRule is one inbound rule of a group, with the condition of its
// existence and a stable identity.
type groupRule struct {
	r  plan.Rule
	c  cond
	id string
}

// openRule is any rule: protocol, ports, sources and source group unknown.
func openRule(from plan.Provenance) plan.Rule {
	f := plan.StatusUnknown
	return plan.Rule{
		Protocol: plan.Text{Status: f, From: from}, Ports: plan.Ports{Status: f, From: from},
		Sources: plan.Prefixes{Status: f, From: from}, SourceGroup: plan.Ref{Status: f, From: from},
		Self: plan.Bool{Status: f, From: from}, From: from,
	}
}

func (lw *lowering) rulesOf(g string) []groupRule {
	var out []groupRule
	n := lw.net(g)
	from := plan.Provenance{Address: g, Attr: "ingress"}
	if n != nil {
		switch {
		case n.IngressStatus == plan.StatusKnown:
			for i, r := range n.Ingress {
				out = append(out, groupRule{r, lw.known(r.From), g + "#" + strconv.Itoa(i)})
			}
		case n.IngressStatus.Free():
			out = append(out, groupRule{openRule(from), lw.free("ingress_unknown", from), g + "#open"})
		}
	}
	for _, typ := range []string{"aws_vpc_security_group_ingress_rule", "aws_security_group_rule"} {
		for _, rr := range lw.byType[typ] {
			rn := rr.Network
			var c cond
			switch {
			case rn.SecurityGroup.Status.Known() && rn.SecurityGroup.Address == g:
				c = lw.known(rn.SecurityGroup.From)
			case rn.SecurityGroup.Status.Free():
				c = lw.free("rule_group", rn.SecurityGroup.From, g)
			default:
				continue
			}
			rfrom := plan.Provenance{Address: rr.Address, Attr: "type"}
			switch {
			case rn.IngressStatus == plan.StatusKnown:
				for i, r := range rn.Ingress {
					out = append(out, groupRule{r, and(c, lw.known(r.From)), rr.Address + "#" + strconv.Itoa(i)})
				}
			case rn.IngressStatus.Free():
				out = append(out, groupRule{openRule(rfrom), and(c, lw.free("ingress_unknown", rfrom)), rr.Address + "#open"})
			}
		}
	}
	return out
}

type flow struct {
	proto reach.Proto
	ports reach.PortRange
	c     cond
}

// flows are the protocol and port alternatives of a rule (ICMP is outside
// the hypothesis of no_reach: tcp and udp only).
func (lw *lowering) flows(gr groupRule) []flow {
	r := gr.r
	var protos []flow
	switch {
	case r.Protocol.Status.Known():
		switch r.Protocol.Value {
		case "tcp":
			protos = []flow{{proto: reach.TCP}}
		case "udp":
			protos = []flow{{proto: reach.UDP}}
		case "all":
			protos = []flow{{proto: reach.TCP}, {proto: reach.UDP}}
		}
	case r.Protocol.Status.Free():
		c := lw.free("protocol", r.Protocol.From, gr.id)
		protos = []flow{{proto: reach.TCP, c: c}, {proto: reach.UDP, c: c}}
	}
	var ports reach.PortRange
	var pc cond
	switch {
	case r.Ports.Status.Known():
		low, high := max(1, r.Ports.Low), r.Ports.High
		if high < low || high > 65535 {
			return nil
		}
		ports = reach.PortRange{From: uint16(low), To: uint16(high)} //nolint:gosec // G115: 1 <= low <= high <= 65535 checked above.
	case r.Ports.Status.Free():
		ports, pc = reach.PortRange{From: 1, To: 65535}, lw.free("ports", r.Ports.From, gr.id)
	default:
		return nil
	}
	for i := range protos {
		protos[i].ports, protos[i].c = ports, and(protos[i].c, pc)
	}
	return protos
}

func (lw *lowering) emit(line Line, rule reach.Rule, cs ...cond) {
	if lw.err != nil {
		return
	}
	if rule.Src == rule.Dst {
		return
	}
	c := and(cs...)
	guard := slices.Clone(c.atoms)
	slices.Sort(guard)
	because := slices.Clone(c.because)
	slices.SortFunc(because, cmpProvenance)
	lw.rules = append(lw.rules, GuardedRule{Line: line, Rule: rule, Guard: slices.Compact(guard), Because: slices.Compact(because)})
	if len(lw.rules) > maxLoweredRules {
		lw.err = ErrNetworkTooLarge
	}
}

func cmpProvenance(a, b plan.Provenance) int {
	return cmp.Or(strings.Compare(a.Address, b.Address), strings.Compare(a.Attr, b.Attr), strings.Compare(string(a.Side), string(b.Side)))
}

// into lowers every rule towards node x.
func (lw *lowering) into(x string) {
	line := LineN1
	if lw.facts[x].Type == "aws_db_instance" {
		line = LineN2
	}
	var exposure []cond // public address and routed subnet
	if pubs := lw.public(x); len(pubs) > 0 {
		var routes []cond
		if subs, sc, ok := lw.subnetsOf(x); ok {
			for _, s := range subs {
				for _, r := range lw.routed(s) {
					routes = append(routes, and(sc, r))
				}
			}
		} else {
			routes = []cond{lw.free("subnet_routed", plan.Provenance{Address: x})}
		}
		exposure = cross(pubs, routes)
	}
	for _, g := range lw.byType["aws_security_group"] {
		members := lw.member(x, g.Address)
		if len(members) == 0 {
			continue
		}
		for _, gr := range lw.rulesOf(g.Address) {
			fs := lw.flows(gr)
			for _, m := range members {
				for _, f := range fs {
					base := and(m, gr.c, f.c)
					lw.sources(line, x, g.Address, gr, f, base, exposure)
				}
			}
		}
	}
	// A group outside the plan (an identifier that resolves to nothing) or
	// the default group of the VPC (no group at all): its rules are unknown,
	// an open rule guarded by an atom (review of M3P P2a).
	refs := lw.net(x).SecurityGroups
	var meaning string
	switch {
	case refs.Status.Free():
		meaning = "group_outside_plan"
	case refs.Status == plan.StatusAbsent:
		meaning = "default_group"
	default:
		return
	}
	pseudo := "\x00" + meaning + "|" + x
	gr := groupRule{openRule(refs.From), lw.free(meaning, refs.From), pseudo}
	for _, f := range lw.flows(gr) {
		lw.sources(line, x, pseudo, gr, f, and(gr.c, f.c), exposure)
	}
}

// sources emits the rules of one flow of one rule of group g towards x.
func (lw *lowering) sources(line Line, x, g string, gr groupRule, f flow, base cond, exposure []cond) {
	r := gr.r
	rule := func(src string, sources []netip.Prefix) reach.Rule {
		return reach.Rule{Action: reach.Allow, Src: src, Dst: x, Proto: f.proto, Ports: f.ports, Sources: sources}
	}
	var public []netip.Prefix
	private := false
	var sc cond
	switch {
	case r.Sources.Status.Known():
		for _, p := range r.Sources.Value {
			if !p.Addr().Is4() {
				continue // IPv6: an additive gap
			}
			if plan.PublicPrefix(p) {
				public = append(public, p)
			}
			private = private || plan.TouchesPrivate(p)
		}
	case r.Sources.Status.Free():
		sc = lw.free("sources", r.Sources.From, gr.id)
		private = true
	}
	// N1, N2: from internet.
	if len(public) > 0 || r.Sources.Status.Free() {
		for _, e := range exposure {
			lw.emit(line, rule(reach.Internet, public), base, sc, e)
		}
	}
	// N4: private source, every node of the same VPC.
	if private {
		for _, y := range lw.nodes {
			if y == x {
				continue
			}
			for _, v := range lw.sameVPC(y, x) {
				lw.emit(LineN4, rule(y, nil), base, sc, v)
			}
		}
	}
	// N3: source group, or self.
	var sourceGroups []struct {
		group string
		c     cond
	}
	switch {
	case r.SourceGroup.Status.Known():
		sourceGroups = append(sourceGroups, struct {
			group string
			c     cond
		}{r.SourceGroup.Address, lw.known(r.SourceGroup.From)})
	case r.SourceGroup.Status.Free():
		for _, g2 := range lw.byType["aws_security_group"] {
			sourceGroups = append(sourceGroups, struct {
				group string
				c     cond
			}{g2.Address, lw.free("source_group", r.SourceGroup.From, gr.id, g2.Address)})
		}
		// A source group outside the plan may hold any node.
		for _, y := range lw.nodes {
			if y != x {
				lw.emit(LineN3, rule(y, nil), base, lw.free("source_outside_plan", r.SourceGroup.From, gr.id, y))
			}
		}
	}
	switch {
	case r.Self.Status.Known() && r.Self.Value:
		sourceGroups = append(sourceGroups, struct {
			group string
			c     cond
		}{g, lw.known(r.Self.From)})
	case r.Self.Status.Free():
		sourceGroups = append(sourceGroups, struct {
			group string
			c     cond
		}{g, lw.free("self", r.Self.From, gr.id)})
	}
	for _, sg := range sourceGroups {
		for _, y := range lw.nodes {
			if y == x {
				continue
			}
			for _, m := range lw.member(y, sg.group) {
				lw.emit(LineN3, rule(y, nil), base, sg.c, m)
			}
		}
	}
}

// network sorts and deduplicates the result.
func (lw *lowering) network() Network {
	key := func(r GuardedRule) string {
		var b strings.Builder
		b.WriteString(string(r.Line) + "|" + r.Rule.Src + "|" + r.Rule.Dst + "|" + string(r.Rule.Proto) + "|" +
			strconv.Itoa(int(r.Rule.Ports.From)) + "-" + strconv.Itoa(int(r.Rule.Ports.To)) + "|")
		for _, p := range r.Rule.Sources {
			b.WriteString(p.String() + ",")
		}
		b.WriteString("|" + strings.Join(r.Guard, ","))
		return b.String()
	}
	merged := map[string]GuardedRule{}
	for _, r := range lw.rules {
		k := key(r)
		if old, ok := merged[k]; ok {
			r.Because = append(old.Because, r.Because...)
			slices.SortFunc(r.Because, cmpProvenance)
			r.Because = slices.Compact(r.Because)
		}
		merged[k] = r
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := Network{Nodes: lw.nodes, Rules: []GuardedRule{}}
	if out.Nodes == nil {
		out.Nodes = []string{}
	}
	for _, k := range keys {
		out.Rules = append(out.Rules, merged[k])
	}
	for _, a := range lw.atoms {
		out.Atoms = append(out.Atoms, a)
	}
	slices.SortFunc(out.Atoms, func(a, b Atom) int { return strings.Compare(a.ID, b.ID) })
	for g := range lw.gaps {
		if g.Class == plan.ClassUnsupportedRestrictive {
			out.Coverage.Restrictive = append(out.Coverage.Restrictive, g)
		} else {
			out.Coverage.Additive = append(out.Coverage.Additive, g)
		}
	}
	byGap := func(a, b Gap) int {
		return cmp.Or(strings.Compare(a.Address, b.Address), strings.Compare(a.Reason, b.Reason))
	}
	slices.SortFunc(out.Coverage.Restrictive, byGap)
	slices.SortFunc(out.Coverage.Additive, byGap)
	return out
}

// Under is the reach model of the rules whose atoms are all true in assign.
func (n Network) Under(assign map[string]bool) reach.Model {
	m := reach.Model{Nodes: slices.Clone(n.Nodes)}
	seen := map[string]bool{}
	for _, r := range n.Rules {
		if !slices.ContainsFunc(r.Guard, func(a string) bool { return !assign[a] }) {
			k := ruleKey(r.Rule)
			if !seen[k] {
				seen[k] = true
				m.Rules = append(m.Rules, r.Rule)
			}
		}
	}
	return m
}

// Concrete is the model at its widest: every unknown atom true (D4).
func (n Network) Concrete() reach.Model {
	all := map[string]bool{}
	for _, a := range n.Atoms {
		all[a.ID] = true
	}
	return n.Under(all)
}

func ruleKey(r reach.Rule) string {
	var b strings.Builder
	b.WriteString(r.Action + "|" + r.Src + "|" + r.Dst + "|" + string(r.Proto) + "|" + strconv.Itoa(int(r.Ports.From)) + "-" + strconv.Itoa(int(r.Ports.To)))
	for _, p := range r.Sources {
		b.WriteString("|" + p.String())
	}
	return b.String()
}
