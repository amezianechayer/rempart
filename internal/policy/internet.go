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

// mappedV4 is the space of the IPv4-mapped IPv6 addresses.
var mappedV4 = netip.MustParsePrefix("::ffff:0.0.0.0/96")

// canonical reads an IPv4-mapped IPv6 prefix as the IPv4 prefix it is, and
// an IPv6 prefix wider than the mapped space as also the whole IPv4 space.
func canonical(p netip.Prefix) []netip.Prefix {
	p = p.Masked()
	switch {
	case p.Addr().Is4In6() && p.Bits() >= 96:
		return []netip.Prefix{netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()}
	case p.Addr().Is6() && p.Bits() < 96 && p.Contains(mappedV4.Addr()):
		return []netip.Prefix{p, netip.MustParsePrefix("0.0.0.0/0")}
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

// groupOf is the group a firewall resource belongs to: itself for a group,
// the group its semantic attribute references for a rule, the unresolved
// group for a rule whose group is not resolved, itself otherwise.
func groupOf(r IaCResource) string {
	if r.Kind != "firewall_rule" {
		return r.Address
	}
	for _, attr := range []string{"security_group_id", "network_security_group_name", "network_security_group_id"} {
		if refs := r.Refs[attr]; len(refs) == 1 {
			return refs[0]
		}
	}
	return unresolvedGroup
}

// markInternet sets the fact internet of every ingress rule: per group, when
// the union of the public sources of its rules reaches the threshold, every
// ingress rule of that group (the group is open to the whole Internet).
func markInternet(rs []IaCResource) {
	groups := map[string][]netip.Prefix{}
	for i := range rs {
		g := groupOf(rs[i])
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
	for g, ps := range groups {
		open[g] = reachesInternet(ps)
	}
	for i := range rs {
		if !open[groupOf(rs[i])] {
			continue
		}
		for j := range rs[i].Ingress {
			rs[i].Ingress[j].Internet = true
		}
	}
}

// internetConsistent reports whether the fact internet of rs is the one
// computed from their sources (a forged input is refused by Check).
func internetConsistent(rs []IaCResource) bool {
	cp := make([]IaCResource, len(rs))
	for i, r := range rs {
		cp[i] = r
		cp[i].Ingress = slices.Clone(r.Ingress)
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
