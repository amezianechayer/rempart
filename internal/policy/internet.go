package policy

import (
	"net/netip"
	"slices"
)

// The fact internet of an ingress rule (review of M3-T03b, third high
// finding): an exposure to the whole Internet is not only 0.0.0.0/0 or ::/0
// written as such.

// Thresholds of a public source counted as the Internet: a prefix as wide as
// /8 in IPv4 (16 million addresses) or /32 in IPv6, or wider.
const (
	internetBitsV4 = 8
	internetBitsV6 = 32
)

// privateRanges are never the Internet.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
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

func wide(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() <= internetBitsV4
	}
	return p.Bits() <= internetBitsV6
}

// lastAddr is the last address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().AsSlice()
	for i := range a {
		bitsHere := p.Bits() - 8*i
		switch {
		case bitsHere <= 0:
			a[i] = 0xff
		case bitsHere < 8:
			a[i] |= 0xff >> bitsHere
		}
	}
	out, _ := netip.AddrFromSlice(a)
	return out
}

// covers reports whether the public sources ps, with the private ranges
// that are never the Internet, cover the whole space of one family: the
// public sources then cover the whole Internet of that family.
func covers(ps []netip.Prefix, v4 bool) bool {
	type span struct{ lo, hi netip.Addr }
	var spans []span
	for _, p := range ps {
		if p.Addr().Is4() == v4 {
			spans = append(spans, span{p.Masked().Addr(), lastAddr(p)})
		}
	}
	if len(spans) == 0 {
		return false
	}
	for _, p := range privateRanges {
		if p.Addr().Is4() == v4 {
			spans = append(spans, span{p.Masked().Addr(), lastAddr(p)})
		}
	}
	slices.SortFunc(spans, func(a, b span) int { return a.lo.Compare(b.lo) })
	first, last := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")
	if !v4 {
		first, last = netip.MustParseAddr("::"), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	}
	if spans[0].lo != first {
		return false
	}
	reach := spans[0].hi
	for _, s := range spans[1:] {
		if reach == last {
			return true
		}
		if s.lo.Compare(reach.Next()) > 0 {
			return false
		}
		if s.hi.Compare(reach) > 0 {
			reach = s.hi
		}
	}
	return reach == last
}

// groupOf is the group a firewall resource belongs to: itself for a group,
// the group its semantic attribute references for a rule, "" otherwise.
func groupOf(r IaCResource) string {
	switch r.Kind {
	case "firewall":
		return r.Address
	case "firewall_rule":
		for _, attr := range []string{"security_group_id", "network_security_group_name", "network_security_group_id"} {
			if refs := r.Refs[attr]; len(refs) == 1 {
				return refs[0]
			}
		}
	}
	return ""
}

// markInternet sets the fact internet of every ingress rule: a public source
// as wide as the threshold; then, per group, when the union of the public
// sources of its rules covers a whole family, every rule of that group.
func markInternet(rs []IaCResource) {
	groups := map[string][]netip.Prefix{}
	for i := range rs {
		g := groupOf(rs[i])
		for j := range rs[i].Ingress {
			for _, c := range rs[i].Ingress[j].CIDRs {
				p, err := netip.ParsePrefix(c)
				if err != nil || !public(p) {
					continue
				}
				if wide(p) {
					rs[i].Ingress[j].Internet = true
				}
				key := g
				if key == "" {
					key = rs[i].Address
				}
				groups[key] = append(groups[key], p)
			}
		}
	}
	for i := range rs {
		key := groupOf(rs[i])
		if key == "" {
			key = rs[i].Address
		}
		if !covers(groups[key], true) && !covers(groups[key], false) {
			continue
		}
		// The group is open to the whole Internet: every ingress rule of it
		// is judged as such (least safe), a private one included.
		for j := range rs[i].Ingress {
			rs[i].Ingress[j].Internet = true
		}
	}
}
