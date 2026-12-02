package policy

import (
	"math/big"
	"net/netip"
	"slices"
)

// The fact internet of an ingress rule (review of M3-T03b, third high
// finding and its second pass): an exposure to the whole Internet is not
// only 0.0.0.0/0 or ::/0 written as such.

// Thresholds of the Internet, counted in public addresses of the union of
// the sources of a group: 2^24 in IPv4 (a /8), 2^96 in IPv6 (a /32). A single
// prefix as wide is a group on its own; prefixes split finer, or leaving out
// space the Internet never uses, count by their union.
const (
	internetBitsV4 = 24
	internetBitsV6 = 96
)

// privateRanges are never the Internet.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
}

// embeddedV4 are the IPv6 spaces that carry IPv4 addresses in their last 32
// bits: IPv4-mapped addresses and the NAT64 well-known prefix (third pass of
// the review of M3-T03b).
var embeddedV4 = []netip.Prefix{netip.MustParsePrefix("::ffff:0.0.0.0/96"), netip.MustParsePrefix("64:ff9b::/96")}

// canonical reads an IPv6 prefix inside an embedding space as the IPv4
// prefix it carries, and an IPv6 prefix wider than an embedding space as also
// the whole IPv4 space.
func canonical(p netip.Prefix) []netip.Prefix {
	p = p.Masked()
	if !p.Addr().Is6() {
		return []netip.Prefix{p}
	}
	for _, e := range embeddedV4 {
		switch {
		case p.Bits() >= 96 && e.Contains(p.Addr()):
			a := p.Addr().As16()
			return []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte(a[12:])), p.Bits()-96).Masked()}
		case p.Bits() < 96 && p.Contains(e.Addr()):
			return []netip.Prefix{p, netip.MustParsePrefix("0.0.0.0/0")}
		}
	}
	return []netip.Prefix{p}
}

// public reports whether p is not wholly inside a private range.
func public(p netip.Prefix) bool {
	for _, r := range privateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return false
		}
	}
	return true
}

func toInt(a netip.Addr) *big.Int { return new(big.Int).SetBytes(a.AsSlice()) }

// unionSize is the number of addresses of the union of ps of one family.
func unionSize(ps []netip.Prefix, v4 bool) *big.Int {
	type span struct{ lo, hi *big.Int }
	var spans []span
	for _, p := range ps {
		if p.Addr().Is4() != v4 {
			continue
		}
		width := 128
		if v4 {
			width = 32
		}
		lo := toInt(p.Masked().Addr())
		size := new(big.Int).Lsh(big.NewInt(1), uint(width-p.Bits()))
		spans = append(spans, span{lo, new(big.Int).Sub(new(big.Int).Add(lo, size), big.NewInt(1))})
	}
	slices.SortFunc(spans, func(a, b span) int { return a.lo.Cmp(b.lo) })
	total := new(big.Int)
	var cur *span
	for i := range spans {
		s := spans[i]
		if cur != nil && s.lo.Cmp(new(big.Int).Add(cur.hi, big.NewInt(1))) <= 0 {
			if s.hi.Cmp(cur.hi) > 0 {
				cur.hi = s.hi
			}
			continue
		}
		if cur != nil {
			total.Add(total, new(big.Int).Add(new(big.Int).Sub(cur.hi, cur.lo), big.NewInt(1)))
		}
		cur = &s
	}
	if cur != nil {
		total.Add(total, new(big.Int).Add(new(big.Int).Sub(cur.hi, cur.lo), big.NewInt(1)))
	}
	return total
}

// reachesInternet reports whether the public sources ps reach the threshold
// in one family.
func reachesInternet(ps []netip.Prefix) bool {
	return unionSize(ps, true).Cmp(new(big.Int).Lsh(big.NewInt(1), internetBitsV4)) >= 0 ||
		unionSize(ps, false).Cmp(new(big.Int).Lsh(big.NewInt(1), internetBitsV6)) >= 0
}

// unresolvedGroup gathers the rules whose group is not resolved to one
// resource of the plan (literal identifier, variable of a module,
// conditional): judged together, the least safe reading.
const unresolvedGroup = "\x00unresolved"

// ruleGroupAttr is, per firewall rule type, the attribute that attaches the
// rule to its group (its form is fixed by the static gate).
var ruleGroupAttr = map[string]string{
	"aws_security_group_rule":             "security_group_id",
	"aws_vpc_security_group_ingress_rule": "security_group_id",
	"azurerm_network_security_rule":       "network_security_group_name",
}

// groupOf is the group a firewall resource belongs to: itself for a group;
// for a rule, the single reference of its attachment attribute when it
// designates a firewall of the plan (third pass of the review of M3-T03b),
// the unresolved group otherwise.
func groupOf(r IaCResource, firewalls map[string]bool) string {
	if r.Kind != "firewall_rule" {
		return r.Address
	}
	if refs := r.Refs[ruleGroupAttr[r.Type]]; len(refs) == 1 && firewalls[refs[0]] {
		return refs[0]
	}
	return unresolvedGroup
}

// markInternet sets the fact internet of every ingress rule: per group, when
// the union of the public sources of its rules reaches the threshold, every
// ingress rule of that group (the group is open to the whole Internet).
func markInternet(rs []IaCResource) {
	firewalls := map[string]bool{}
	for _, r := range rs {
		if r.Kind == "firewall" {
			firewalls[r.Address] = true
		}
	}
	groups := map[string][]netip.Prefix{}
	for i := range rs {
		g := groupOf(rs[i], firewalls)
		for j := range rs[i].Ingress {
			rs[i].Ingress[j].Internet = false
			for _, c := range rs[i].Ingress[j].CIDRs {
				p, err := netip.ParsePrefix(c)
				if err != nil {
					continue
				}
				for _, q := range canonical(p) {
					if public(q) {
						groups[g] = append(groups[g], q)
					}
				}
			}
		}
	}
	open := map[string]bool{}
	var residual []netip.Prefix
	for g, ps := range groups {
		if open[g] = reachesInternet(ps); !open[g] {
			residual = append(residual, ps...)
		}
	}
	// Residual reserve (third pass of the review of M3-T03b): groups each
	// under the threshold whose public sources reach it together (decoy
	// groups, groups combined on one interface) expose the plan as a whole:
	// every ingress rule of the plan is marked, the least safe reading.
	reserve := reachesInternet(residual)
	for i := range rs {
		g := groupOf(rs[i], firewalls)
		for j := range rs[i].Ingress {
			if open[g] || reserve {
				rs[i].Ingress[j].Internet = true
			}
		}
	}
}

// internetConsistent reports whether the fact internet of rs is the one
// computed from their sources (a forged input is refused by Check).
func internetConsistent(rs []IaCResource) bool {
	cp := slices.Clone(rs)
	for i := range cp {
		cp[i].Ingress = slices.Clone(rs[i].Ingress)
	}
	markInternet(cp)
	for i := range rs {
		for j := range rs[i].Ingress {
			if rs[i].Ingress[j].Internet != cp[i].Ingress[j].Internet {
				return false
			}
		}
	}
	return true
}
