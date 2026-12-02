package plan

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
)

// Readers of plan values (ADR 0017 D3), shared by IaCInput and the formal
// model: one reading of the plan, never a second one.

// Tri is a value of the plan: known true, known false, or absent or unknown.
type Tri int

// Values of a Tri.
const (
	TriUnknown Tri = iota
	TriYes
	TriNo
)

// AnyIPv4 is the whole IPv4 Internet: the reading of a source outside the
// grammar of a CIDR (least safe).
const AnyIPv4 = "0.0.0.0/0"

// UnknownAt reports whether any part of the attribute is unknown at plan
// time (after_unknown mirrors the value: a true leaf is unknown).
func UnknownAt(r Resource, attr string) bool {
	return UnknownPath(r.AfterUnknown, attr)
}

// WrittenUnknown is UnknownAt for a rule list the provider also computes
// from separate resources (obligation (jd)): unknown and not written by the
// configuration, it is that computed value, empty here (the separate
// resources are judged on their own); written, or with an unknown
// configuration, the least safe reading.
func WrittenUnknown(r Resource, attr string) bool {
	return UnknownAt(r, attr) && (r.Configured == nil || slices.Contains(r.Configured, attr))
}

// UnknownPath follows path in an after_unknown tree, through every element
// of a list, and reports whether a true leaf lies at or under it.
func UnknownPath(v any, path ...string) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		return slices.ContainsFunc(x, func(e any) bool { return UnknownPath(e, path...) })
	case map[string]any:
		if len(path) == 0 {
			for _, e := range x {
				if UnknownPath(e) {
					return true
				}
			}
			return false
		}
		return UnknownPath(x[path[0]], path[1:]...)
	}
	return false
}

// BoolAt reads a boolean attribute; unknown or absent is TriUnknown.
func BoolAt(r Resource, attr string) Tri {
	if UnknownAt(r, attr) {
		return TriUnknown
	}
	return BoolIn(r.After, attr)
}

// BoolIn reads a boolean key of an object; absent or not a boolean is
// TriUnknown.
func BoolIn(m map[string]any, attr string) Tri {
	switch m[attr] {
	case true:
		return TriYes
	case false:
		return TriNo
	}
	return TriUnknown
}

// ListAt reads a list attribute; nil when absent or not a list.
func ListAt(r Resource, attr string) []any {
	l, _ := r.After[attr].([]any)
	return l
}

// StringsIn reads the strings of a list, or a single string; other
// elements are dropped.
func StringsIn(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, x)
	}
	return out
}

// IntIn reads an integer key of an object.
func IntIn(m map[string]any, attr string) (int, bool) {
	switch x := m[attr].(type) {
	case json.Number:
		n, err := strconv.Atoi(x.String())
		return n, err == nil
	case float64:
		return int(x), x == float64(int(x))
	}
	return 0, false
}

// CIDRs canonicalizes CIDR sources; a source outside the grammar becomes
// the whole Internet (least safe).
func CIDRs(raw []string) []string {
	out := []string{}
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked().String())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
			continue
		}
		out = append(out, AnyIPv4)
	}
	return out
}

// PortRange reads from and to; absent, unknown or out of bounds is every
// port, and 0-0 (protocol -1) too.
func PortRange(m map[string]any, from, to string) (int, int) {
	f, okF := IntIn(m, from)
	t, okT := IntIn(m, to)
	if !okF || !okT || f < 0 || t > 65535 || f > t {
		return 0, 65535
	}
	if f == 0 && t == 0 {
		return 0, 65535
	}
	return f, t
}

// PrivateRanges are never the Internet (shared by IaCInput and the formal
// model, ADR 0017 D4).
var PrivateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
}

// PublicPrefix reports whether p is not wholly inside a private range.
func PublicPrefix(p netip.Prefix) bool {
	for _, r := range PrivateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return false
		}
	}
	return true
}

// TouchesPrivate reports whether p overlaps a private range.
func TouchesPrivate(p netip.Prefix) bool {
	for _, r := range PrivateRanges {
		if r.Overlaps(p) {
			return true
		}
	}
	return false
}
