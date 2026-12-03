package plan

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Transition (ADR 0017 D3): the prior snapshot is prior_state, the
// candidate the planned values; a resource without change entry stays as in
// the prior state. Data sources and deposed objects enter neither.
//
// References: a known identifier is resolved by the resource of the same
// snapshot carrying it; an unknown one by the references of the
// configuration (decision 1 of the plan of M3-T03b), only when they name
// exactly the resources needed; otherwise the reference is unknown.

var (
	tagKeyRe   = regexp.MustCompile(`^[A-Za-z0-9_.:/=+@-]{1,128}$`)
	tagValueRe = regexp.MustCompile(`^[A-Za-z0-9_.:/=+@-]{0,256}$`)
)

// Transition builds the prior and candidate snapshots of a decoded plan.
func Transition(p Plan) (prior, candidate Snapshot, err error) {
	var before, after []Resource
	for _, r := range p.PriorState {
		if r.Mode == ModeManaged && r.Deposed == "" {
			before = append(before, r)
		}
	}
	changed := map[string]bool{}
	for _, r := range p.Resources {
		if r.Mode != ModeManaged || r.Deposed != "" {
			continue
		}
		changed[r.Address] = true
		if slices.Equal(r.Actions, []Action{ActionDelete}) {
			continue
		}
		if r.After == nil {
			return Snapshot{}, Snapshot{}, invalid("change without planned values")
		}
		after = append(after, r)
	}
	for _, r := range before {
		if !changed[r.Address] {
			after = append(after, r)
		}
	}
	slices.SortFunc(after, func(a, b Resource) int { return strings.Compare(a.Address, b.Address) })
	return snapshot(SidePrior, before), snapshot(SideCandidate, after), nil
}

// index resolves identifiers and configuration references in one snapshot.
type index struct {
	side  Side
	byID  map[string][]string // type, attribute, value -> addresses
	byCfg map[string][]string // address without instance keys -> addresses
	types map[string]string   // address -> type
}

func idKey(typ, attr, value string) string { return typ + "\x00" + attr + "\x00" + value }

func snapshot(side Side, rs []Resource) Snapshot {
	ix := index{side: side, byID: map[string][]string{}, byCfg: map[string][]string{}, types: map[string]string{}}
	for _, r := range rs {
		ix.types[r.Address] = r.Type
		cfg := instanceRe.ReplaceAllString(r.Address, "")
		ix.byCfg[cfg] = append(ix.byCfg[cfg], r.Address)
		for _, attr := range []string{"id", "name", "arn", "default_route_table_id"} {
			if s, ok := r.After[attr].(string); ok && s != "" && !UnknownAt(r, attr) {
				k := idKey(r.Type, attr, s)
				ix.byID[k] = append(ix.byID[k], r.Address)
			}
		}
	}
	out := Snapshot{Side: side, Resources: []ResourceFacts{}}
	for _, r := range rs {
		class, _ := TypeClassOf(r.Type)
		f := ResourceFacts{Address: r.Address, Type: r.Type, PreviousAddress: r.PreviousAddress, Class: class, Tags: ix.tags(r), ResourcePolicy: ix.resourcePolicy(r)}
		if class == ClassModeled {
			f.Network = ix.network(r)
			f.IAM = ix.iam(r)
		}
		out.Resources = append(out.Resources, f)
	}
	return out
}

func (ix index) from(r Resource, attr string) Provenance {
	return Provenance{Address: r.Address, Attr: attr, Side: ix.side}
}

// lookup returns the addresses of the resources of types whose attr is value.
func (ix index) lookup(types []string, attr, value string) []string {
	var out []string
	for _, t := range types {
		out = append(out, ix.byID[idKey(t, attr, value)]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// formRe is a reference to a resource of the module (type.name), with or
// without one attribute; instance keys removed.
var formRe = regexp.MustCompile(`^([a-z][a-z0-9_]{0,127}\.[A-Za-z_][A-Za-z0-9_-]{0,127})(\.([a-z_][a-z0-9_]{0,63}))?$`)

// configured returns the resources of types the configuration of attr
// references, and whether its value is exactly theirs: every reference of
// the attribute is R or R.<idAttr> (allow-list, second pass of the review of
// M3P P2a); a variable, a local, another attribute or anything else leaves
// the value unknown.
func (ix index) configured(r Resource, attr string, types []string, idAttr string) ([]string, bool) {
	if slices.Contains(r.Indirect, attr) {
		return nil, false
	}
	forms := r.ReferenceForms[attr]
	if len(forms) == 0 {
		return nil, false
	}
	prefix := ""
	if r.ModuleAddress != "" {
		prefix = instanceRe.ReplaceAllString(r.ModuleAddress, "") + "."
	}
	// seen[R] tells whether R.<idAttr> is referenced: a reference to the
	// identifier lists both R and R.<idAttr>, a splat lists R alone (third
	// pass of the review of P2b, T238); every R needs its identifier form.
	seen := map[string]bool{}
	var refs []string
	for _, f := range forms {
		m := formRe.FindStringSubmatch(instanceRe.ReplaceAllString(f, ""))
		if m == nil || (m[3] != "" && m[3] != idAttr) {
			return nil, false
		}
		if _, ok := seen[m[1]]; !ok {
			refs = append(refs, m[1])
		}
		seen[m[1]] = seen[m[1]] || m[3] == idAttr
	}
	for i, ref := range refs {
		if !seen[ref] {
			return nil, false
		}
		refs[i] = prefix + ref
	}
	var out []string
	for _, ref := range refs {
		var hit []string
		for _, a := range ix.byCfg[ref] {
			if slices.Contains(types, ix.types[a]) {
				hit = append(hit, a)
			}
		}
		if len(hit) != 1 {
			return nil, false
		}
		out = append(out, hit[0])
	}
	slices.Sort(out)
	return slices.Compact(out), len(out) > 0
}

// ref reads a reference to one resource of types, identified by idAttr.
func (ix index) ref(r Resource, attr string, types []string, idAttr string) Ref {
	from := ix.from(r, attr)
	if UnknownAt(r, attr) {
		if got, ok := ix.configured(r, attr, types, idAttr); ok && len(got) == 1 {
			return Ref{Status: StatusKnown, Address: got[0], From: from, Configured: true}
		}
		return Ref{Status: StatusUnknown, From: from}
	}
	return ix.refValue(r.After[attr], types, idAttr, from)
}

func (ix index) refValue(v any, types []string, idAttr string, from Provenance) Ref {
	switch x := v.(type) {
	case nil:
		return Ref{Status: StatusAbsent, From: from}
	case string:
		if x == "" || x == "local" {
			return Ref{Status: StatusAbsent, From: from}
		}
		if got := ix.lookup(types, idAttr, x); len(got) == 1 {
			return Ref{Status: StatusKnown, Address: got[0], From: from}
		}
		// An identifier outside the snapshot may name anything.
		return Ref{Status: StatusUnknown, From: from}
	}
	return Ref{Status: StatusUnsupported, From: from}
}

// refs reads a list of references to resources of types, element by
// element: unknown elements are matched with the references of the
// configuration not already resolved, when their number is exactly theirs.
func (ix index) refs(r Resource, attr string, types []string, idAttr string) Refs {
	from := ix.from(r, attr)
	u := r.AfterUnknown[attr]
	if u == true {
		if got, ok := ix.configured(r, attr, types, idAttr); ok {
			return Refs{Status: StatusKnown, Addresses: got, From: from, Configured: true}
		}
		return Refs{Status: StatusUnknown, From: from}
	}
	list, isList := r.After[attr].([]any)
	if r.After[attr] == nil {
		return Refs{Status: StatusAbsent, From: from}
	}
	if !isList {
		return Refs{Status: StatusUnsupported, From: from}
	}
	ul, _ := u.([]any)
	status, unknown := StatusKnown, 0
	var got []string
	for i, e := range list {
		if i < len(ul) && UnknownPath(ul[i]) {
			unknown++
			continue
		}
		ref := ix.refValue(e, types, idAttr, from)
		switch ref.Status {
		case StatusKnown:
			got = append(got, ref.Address)
		case StatusAbsent:
		case StatusUnsupported:
			return Refs{Status: StatusUnsupported, From: from}
		default:
			status = StatusUnknown
		}
	}
	configured := false
	if unknown > 0 {
		cfg, ok := ix.configured(r, attr, types, idAttr)
		rest := slices.DeleteFunc(slices.Clone(cfg), func(a string) bool { return slices.Contains(got, a) })
		if !ok || len(rest) != unknown {
			status = StatusUnknown
		} else {
			// Elements matched by the configuration (second pass of the
			// review of P2b, T234).
			got, configured = append(got, rest...), true
		}
	}
	slices.Sort(got)
	got = slices.Compact(got)
	if status == StatusKnown && len(got) == 0 {
		return Refs{Status: StatusAbsent, From: from}
	}
	return Refs{Status: status, Addresses: got, From: from, Configured: configured}
}

func (ix index) boolean(r Resource, attr string) Bool {
	from := ix.from(r, attr)
	if UnknownAt(r, attr) {
		return Bool{Status: StatusUnknown, From: from}
	}
	return boolValue(r.After[attr], from)
}

func boolValue(v any, from Provenance) Bool {
	switch x := v.(type) {
	case nil:
		return Bool{Status: StatusAbsent, From: from}
	case bool:
		return Bool{Status: StatusKnown, Value: x, From: from}
	}
	return Bool{Status: StatusUnsupported, From: from}
}

// prefixes reads CIDR strings; one outside the grammar makes the fact
// unsupported, without value.
func prefixes(raw []any, from Provenance) Prefixes {
	var out []netip.Prefix
	for _, e := range raw {
		s, ok := e.(string)
		if !ok {
			return Prefixes{Status: StatusUnsupported, From: from}
		}
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		return Prefixes{Status: StatusUnsupported, From: from}
	}
	if len(out) == 0 {
		return Prefixes{Status: StatusAbsent, From: from}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return Prefixes{Status: StatusKnown, Value: slices.Compact(out), From: from}
}

func protocol(v any, from Provenance) Text {
	s, ok := v.(string)
	if !ok {
		if v == nil {
			return Text{Status: StatusAbsent, From: from}
		}
		return Text{Status: StatusUnsupported, From: from}
	}
	switch strings.ToLower(s) {
	case "tcp", "6":
		return Text{Status: StatusKnown, Value: "tcp", From: from}
	case "udp", "17":
		return Text{Status: StatusKnown, Value: "udp", From: from}
	case "icmp", "1", "icmpv6", "58":
		return Text{Status: StatusKnown, Value: "icmp", From: from}
	case "-1", "all":
		return Text{Status: StatusKnown, Value: "all", From: from}
	}
	return Text{Status: StatusUnsupported, From: from}
}

func intValue(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil || i < -1 || i > 65535 {
		return 0, false
	}
	return int(i), true
}

// ports reads a port range; protocol all or icmp is every port, 0-0 too.
func ports(m map[string]any, um any, proto Text, fromAttr, toAttr string, from Provenance) Ports {
	if proto.Status == StatusKnown && (proto.Value == "all" || proto.Value == "icmp") {
		return Ports{Status: StatusKnown, Low: 0, High: 65535, From: from}
	}
	if UnknownPath(um, fromAttr) || UnknownPath(um, toAttr) {
		return Ports{Status: StatusUnknown, From: from}
	}
	if m[fromAttr] == nil && m[toAttr] == nil {
		return Ports{Status: StatusAbsent, From: from}
	}
	f, okF := intValue(m[fromAttr])
	t, okT := intValue(m[toAttr])
	if !okF || !okT || f < 0 || f > t {
		return Ports{Status: StatusUnsupported, From: from}
	}
	if f == 0 && t == 0 {
		t = 65535
	}
	return Ports{Status: StatusKnown, Low: f, High: t, From: from}
}

// resourcePolicies lists the types of the table whose resource policy may
// grant an identity rights (finding 1 of the review of P2b).
var resourcePolicies = map[string]string{"aws_kms_key": "policy"}

func (ix index) resourcePolicy(r Resource) Text {
	attr, ok := resourcePolicies[r.Type]
	if !ok {
		return Text{Status: StatusAbsent, From: ix.from(r, "")}
	}
	t := Text{Status: StatusAbsent, From: ix.from(r, attr)}
	switch v := r.After[attr]; {
	case UnknownAt(r, attr):
		t.Status = StatusUnknown
	case v != nil && v != "":
		t.Status = StatusKnown
	}
	return t
}

// tags reads the effective tags (tags_all); the tags written in the resource
// only when the plan has no tags_all at all. Effective tags unknown at plan
// time are unknown, never those written (finding 2 of the review of P2b).
func (ix index) tags(r Resource) Tags {
	attr := "tags_all"
	if _, ok := r.After[attr].(map[string]any); !ok && !UnknownAt(r, attr) {
		attr = "tags"
	}
	from := ix.from(r, attr)
	if UnknownAt(r, attr) {
		return Tags{Status: StatusUnknown, From: from}
	}
	m, ok := r.After[attr].(map[string]any)
	if !ok {
		return Tags{Status: StatusAbsent, From: from}
	}
	out := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok && tagKeyRe.MatchString(k) && tagValueRe.MatchString(s) {
			out[k] = s
		}
	}
	return Tags{Status: StatusKnown, Value: out, From: from}
}

func absentRef(from Provenance) Ref { return Ref{Status: StatusAbsent, From: from} }

// network reads the network facts of a modeled type; other modeled types
// (IAM) have every network fact absent.
func (ix index) network(r Resource) *NetworkFacts {
	none := ix.from(r, "")
	n := &NetworkFacts{
		VPC: absentRef(none), Subnet: absentRef(none), RouteTable: absentRef(none), SecurityGroup: absentRef(none),
		SubnetGroup: absentRef(none), Instance: absentRef(none), Gateway: absentRef(none),
		SecurityGroups: Refs{Status: StatusAbsent, From: none}, Subnets: Refs{Status: StatusAbsent, From: none},
		PublicIP: Bool{Status: StatusAbsent, From: none}, PublicOnLaunch: Bool{Status: StatusAbsent, From: none},
		PublicAddress: Bool{Status: StatusAbsent, From: none},
		RoutesStatus:  StatusAbsent, IngressStatus: StatusAbsent,
	}
	vpc := []string{"aws_vpc"}
	tables := []string{"aws_route_table", "aws_default_route_table"}
	groups := []string{"aws_security_group"}
	switch r.Type {
	case "aws_vpc":
		n.RouteTable = ix.ref(r, "main_route_table_id", tables, "id")
	case "aws_subnet":
		n.VPC = ix.ref(r, "vpc_id", vpc, "id")
		n.PublicOnLaunch = ix.boolean(r, "map_public_ip_on_launch")
	case "aws_internet_gateway":
		n.VPC = ix.ref(r, "vpc_id", vpc, "id")
	case "aws_route_table":
		n.VPC = ix.ref(r, "vpc_id", vpc, "id")
		n.Routes, n.RoutesStatus = ix.inlineRoutes(r)
	case "aws_default_route_table":
		n.VPC = ix.ref(r, "default_route_table_id", vpc, "default_route_table_id")
		n.Routes, n.RoutesStatus = ix.inlineRoutes(r)
	case "aws_route":
		n.RouteTable = ix.ref(r, "route_table_id", tables, "id")
		rt := Route{Target: ix.ref(r, "gateway_id", []string{"aws_internet_gateway"}, "id")}
		rt.Destination, rt.IPv6 = ix.destination(r.After, r.AfterUnknown, "destination_cidr_block", "destination_ipv6_cidr_block", "destination_prefix_list_id", ix.from(r, "destination_cidr_block"))
		n.Gateway, n.Routes, n.RoutesStatus = rt.Target, []Route{rt}, StatusKnown
	case "aws_route_table_association":
		n.Subnet = ix.ref(r, "subnet_id", []string{"aws_subnet"}, "id")
		n.RouteTable = ix.ref(r, "route_table_id", tables, "id")
	case "aws_main_route_table_association":
		n.VPC = ix.ref(r, "vpc_id", vpc, "id")
		n.RouteTable = ix.ref(r, "route_table_id", tables, "id")
	case "aws_security_group":
		n.VPC = ix.ref(r, "vpc_id", vpc, "id")
		n.Ingress, n.IngressStatus = ix.inlineRules(r)
	case "aws_vpc_security_group_ingress_rule":
		n.SecurityGroup = ix.ref(r, "security_group_id", groups, "id")
		n.Ingress, n.IngressStatus = ix.ingressRule(r), StatusKnown
	case "aws_security_group_rule":
		n.SecurityGroup = ix.ref(r, "security_group_id", groups, "id")
		n.Ingress, n.IngressStatus = ix.groupRule(r)
	case "aws_instance":
		n.Subnet = ix.ref(r, "subnet_id", []string{"aws_subnet"}, "id")
		n.SecurityGroups = ix.instanceGroups(r)
		n.PublicIP = ix.boolean(r, "associate_public_ip_address")
		for _, attr := range []string{"launch_template", "network_interface", "primary_network_interface"} {
			if WrittenUnknown(r, attr) || len(ListAt(r, attr)) > 0 {
				n.Unread = append(n.Unread, attr)
			}
		}
		// A refreshed public address (an elastic IP or an association managed
		// elsewhere) is public; unknown, it is computed from the facts above.
		n.PublicAddress = Bool{Status: StatusAbsent, From: ix.from(r, "public_ip")}
		if ip, ok := r.After["public_ip"].(string); ok && !UnknownAt(r, "public_ip") {
			n.PublicAddress = Bool{Status: StatusKnown, Value: ip != "", From: ix.from(r, "public_ip")}
		}
	case "aws_eip":
		n.Instance = ix.ref(r, "instance", []string{"aws_instance"}, "id")
		// Bound through an interface, without a known instance, it may be on
		// any instance.
		if eni, _ := r.After["network_interface"].(string); n.Instance.Status != StatusKnown && (eni != "" || UnknownAt(r, "network_interface")) {
			n.Instance = Ref{Status: StatusUnknown, From: ix.from(r, "network_interface")}
		}
	case "aws_db_instance":
		n.SubnetGroup = ix.ref(r, "db_subnet_group_name", []string{"aws_db_subnet_group"}, "name")
		n.SecurityGroups = ix.refs(r, "vpc_security_group_ids", groups, "id")
		n.PublicIP = ix.boolean(r, "publicly_accessible")
	case "aws_db_subnet_group":
		n.Subnets = ix.refs(r, "subnet_ids", []string{"aws_subnet"}, "id")
	}
	return n
}

// instanceGroups unites vpc_security_group_ids (identifiers) and
// security_groups (names).
func (ix index) instanceGroups(r Resource) Refs {
	a := ix.refs(r, "vpc_security_group_ids", []string{"aws_security_group"}, "id")
	b := ix.refs(r, "security_groups", []string{"aws_security_group"}, "name")
	if a.Status == StatusAbsent {
		return b
	}
	if b.Status == StatusAbsent {
		return a
	}
	status := a.Status
	if b.Status != StatusKnown {
		status = b.Status
	}
	all := append(slices.Clone(a.Addresses), b.Addresses...)
	slices.Sort(all)
	return Refs{Status: status, Addresses: slices.Compact(all), From: a.From}
}

// destination reads the destination of a route.
func (ix index) destination(m map[string]any, um any, v4, v6, list string, from Provenance) (Prefixes, bool) {
	if UnknownPath(um, v4) || UnknownPath(um, v6) || UnknownPath(um, list) {
		return Prefixes{Status: StatusUnknown, From: from}, false
	}
	if s, _ := m[list].(string); s != "" {
		return Prefixes{Status: StatusUnsupported, From: from}, false
	}
	if s, _ := m[v6].(string); s != "" {
		return prefixes([]any{s}, from), true
	}
	return prefixes([]any{m[v4]}, from), false
}

func (ix index) inlineRoutes(r Resource) ([]Route, Status) {
	if WrittenUnknown(r, "route") {
		return nil, StatusUnknown
	}
	from := ix.from(r, "route")
	ul, _ := r.AfterUnknown["route"].([]any)
	var out []Route
	for i, e := range ListAt(r, "route") {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, StatusUnsupported
		}
		var um any
		if i < len(ul) {
			um = ul[i]
		}
		rt := Route{}
		rt.Destination, rt.IPv6 = ix.destination(m, um, "cidr_block", "ipv6_cidr_block", "destination_prefix_list_id", from)
		if UnknownPath(um, "gateway_id") {
			rt.Target = Ref{Status: StatusUnknown, From: from}
		} else {
			rt.Target = ix.refValue(m["gateway_id"], []string{"aws_internet_gateway"}, "id", from)
		}
		out = append(out, rt)
	}
	return out, StatusKnown
}

// rule reads one inbound rule from an object m (its after_unknown um):
// CIDR sources, source group, self, protocol, ports.
func (ix index) rule(m map[string]any, um any, keys ruleKeys, from Provenance) Rule {
	ru := Rule{From: from, Self: Bool{Status: StatusAbsent, From: from}, SourceGroup: absentRef(from)}
	ru.Protocol = protocol(m[keys.protocol], from)
	if UnknownPath(um, keys.protocol) {
		ru.Protocol = Text{Status: StatusUnknown, From: from}
	}
	ru.Ports = ports(m, um, ru.Protocol, keys.from, keys.to, from)
	var raw []any
	unknown := false
	for _, k := range []string{keys.v4, keys.v6} {
		if UnknownPath(um, k) {
			unknown = true
		}
		switch x := m[k].(type) {
		case []any:
			raw = append(raw, x...)
			ru.IPv6 = ru.IPv6 || (k == keys.v6 && len(x) > 0)
		case string:
			raw = append(raw, x)
			ru.IPv6 = ru.IPv6 || (k == keys.v6 && x != "")
		}
	}
	ru.Sources = prefixes(raw, from)
	if unknown {
		ru.Sources = Prefixes{Status: StatusUnknown, From: from}
	}
	switch x := m[keys.prefixList].(type) {
	case []any:
		ru.PrefixList = len(x) > 0
	case string:
		ru.PrefixList = x != ""
	}
	ru.PrefixList = ru.PrefixList || UnknownPath(um, keys.prefixList)
	if keys.self != "" {
		ru.Self = boolValue(m[keys.self], from)
		if UnknownPath(um, keys.self) {
			ru.Self = Bool{Status: StatusUnknown, From: from}
		}
	}
	return ru
}

type ruleKeys struct{ protocol, from, to, v4, v6, prefixList, self string }

var inlineKeys = ruleKeys{"protocol", "from_port", "to_port", "cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "self"}

// inlineRules reads the inline ingress of a group; a rule naming several
// source groups becomes one rule per group (the union is the same).
func (ix index) inlineRules(r Resource) ([]Rule, Status) {
	if WrittenUnknown(r, "ingress") {
		return nil, StatusUnknown
	}
	from := ix.from(r, "ingress")
	ul, _ := r.AfterUnknown["ingress"].([]any)
	var out []Rule
	for i, e := range ListAt(r, "ingress") {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, StatusUnsupported
		}
		var um any
		if i < len(ul) {
			um = ul[i]
		}
		ru := ix.rule(m, um, inlineKeys, from)
		var extra []Rule
		if UnknownPath(um, "security_groups") {
			ru.SourceGroup = Ref{Status: StatusUnknown, From: from}
		} else if gs, _ := m["security_groups"].([]any); len(gs) > 0 {
			for j, g := range gs {
				ref := ix.refValue(g, []string{"aws_security_group"}, "id", from)
				if j == 0 {
					ru.SourceGroup = ref
					continue
				}
				x := ru
				x.Sources, x.Self, x.SourceGroup, x.IPv6, x.PrefixList = Prefixes{Status: StatusAbsent, From: from}, Bool{Status: StatusKnown, From: from}, ref, false, false
				extra = append(extra, x)
			}
		}
		out = append(out, ru)
		out = append(out, extra...)
	}
	return out, StatusKnown
}

func (ix index) ingressRule(r Resource) []Rule {
	keys := ruleKeys{"ip_protocol", "from_port", "to_port", "cidr_ipv4", "cidr_ipv6", "prefix_list_id", ""}
	ru := ix.rule(r.After, r.AfterUnknown, keys, ix.from(r, "ip_protocol"))
	ru.SourceGroup = ix.ref(r, "referenced_security_group_id", []string{"aws_security_group"}, "id")
	return []Rule{ru}
}

func (ix index) groupRule(r Resource) ([]Rule, Status) {
	if UnknownAt(r, "type") {
		return nil, StatusUnknown
	}
	switch r.After["type"] {
	case "egress":
		return nil, StatusKnown
	case "ingress":
	default:
		return nil, StatusUnsupported
	}
	ru := ix.rule(r.After, r.AfterUnknown, inlineKeys, ix.from(r, "type"))
	ru.SourceGroup = ix.ref(r, "source_security_group_id", []string{"aws_security_group"}, "id")
	return []Rule{ru}, StatusKnown
}
