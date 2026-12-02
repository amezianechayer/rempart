package verify

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// SMT encoding of reach (ADR 0017 D7): the semantics of ADR 0010 D1 on a
// lowered network. A hop of a pair (source, destination) exists when some
// packet (protocol, port, source address with its family) is permitted by
// an allow rule whose guard holds and by no deny rule; reachability unfolds
// the hops level by level up to reach.DefaultLimits.MaxDepth, one more level
// telling a saturation from an overflow. Identifiers: a<k> for the atoms
// (sorted by ID), r<k> for every other one, in the order of emission.

// Paths of a no_reach invariant.
const (
	pathDirect     = "direct"
	pathTransitive = "transitive"
)

// ErrEncoding: a network or a query outside the domain of the encoding.
// Fixed reasons: never a value of the plan.
var ErrEncoding = errors.New("verify: network outside the encoding")

func encErr(reason string) error { return fmt.Errorf("%w: %s", ErrEncoding, reason) }

// encoded is one obligation of a network: check 0 is the anti-vacuity,
// check depthCheck (when transitive paths are asked) the bound of the
// unfolding, then check firstTarget+i asks targets[i].
type encoded struct {
	obligation  smt.Obligation
	atoms       []string // atoms[k] is the ID of a<k>
	targets     []string
	depthCheck  int
	firstTarget int
}

type pairKey struct{ src, dst string }

type pairVars struct {
	hop, tcp, port, addr, v4 string
}

type encoder struct {
	s     *smt.Script
	count int
}

func (e *encoder) fresh() string {
	name := "r" + strconv.Itoa(e.count)
	e.count++
	return name
}

func andOf(xs []smt.Expr) smt.Expr {
	switch len(xs) {
	case 0:
		return smt.Bool(true)
	case 1:
		return xs[0]
	}
	return smt.And(xs...)
}

func orOf(xs []smt.Expr) smt.Expr {
	switch len(xs) {
	case 0:
		return smt.Bool(false)
	case 1:
		return xs[0]
	}
	return smt.Or(xs...)
}

// inPrefix: the source address of the packet is in p (its family included).
func inPrefix(v pairVars, p netip.Prefix) smt.Expr {
	addr, v4 := smt.Sym(v.addr), smt.Sym(v.v4)
	if p.Addr().Is4() {
		a := p.Addr().As4()
		net := uint64(a[0])<<24 | uint64(a[1])<<16 | uint64(a[2])<<8 | uint64(a[3])
		mask := uint64(0)
		if p.Bits() > 0 {
			mask = (uint64(0xffffffff) << (32 - p.Bits())) & 0xffffffff
		}
		return smt.And(v4, smt.Eq(smt.App("bvand", addr, smt.BV128(0, mask)), smt.BV128(0, net)))
	}
	a := p.Addr().As16()
	var hi, lo uint64
	for i := range 8 {
		hi = hi<<8 | uint64(a[i])
		lo = lo<<8 | uint64(a[8+i])
	}
	var mhi, mlo uint64
	switch bits := p.Bits(); {
	case bits >= 64:
		mhi = ^uint64(0)
		if bits > 64 {
			mlo = ^uint64(0) << (128 - bits)
		}
	case bits > 0:
		mhi = ^uint64(0) << (64 - bits)
	}
	return smt.And(smt.Not(v4), smt.Eq(smt.App("bvand", addr, smt.BV128(mhi, mlo)), smt.BV128(hi, lo)))
}

func portIn(v pairVars, r reach.PortRange) smt.Expr {
	port := smt.Sym(v.port)
	return smt.And(smt.ULE(smt.BV(uint64(r.From), 16), port), smt.ULE(port, smt.BV(uint64(r.To), 16)))
}

func protoIs(v pairVars, p reach.Proto) smt.Expr {
	if p == reach.TCP {
		return smt.Sym(v.tcp)
	}
	return smt.Not(smt.Sym(v.tcp))
}

// encodeNetwork writes the obligation of no_reach on targets of n, for
// paths among direct and transitive.
func encodeNetwork(n Network, targets, paths []string) (encoded, error) {
	nodes := slices.Clone(n.Nodes)
	slices.Sort(nodes)
	nodes = slices.Compact(nodes)
	isNode := map[string]bool{}
	for _, x := range nodes {
		isNode[x] = true
	}
	tgts := slices.Clone(targets)
	slices.Sort(tgts)
	tgts = slices.Compact(tgts)
	if len(tgts) == 0 || slices.ContainsFunc(tgts, func(x string) bool { return !isNode[x] }) {
		return encoded{}, encErr("targets")
	}
	direct, transitive := false, false
	for _, p := range paths {
		switch p {
		case pathDirect:
			direct = true
		case pathTransitive:
			transitive = true
		default:
			return encoded{}, encErr("path")
		}
	}
	if !direct && !transitive {
		return encoded{}, encErr("path")
	}
	atomIDs := make([]string, 0, len(n.Atoms))
	for _, a := range n.Atoms {
		atomIDs = append(atomIDs, a.ID)
	}
	slices.Sort(atomIDs)
	atomIDs = slices.Compact(atomIDs)
	atomName := map[string]string{}
	for k, id := range atomIDs {
		atomName[id] = "a" + strconv.Itoa(k)
	}

	enc := &encoder{s: smt.NewScript(smt.LogicQFBV)}
	s := enc.s
	for _, id := range atomIDs {
		if err := s.DeclareBool(atomName[id]); err != nil {
			return encoded{}, err
		}
	}

	// Rules by pair; deny rules apart.
	allows := map[pairKey][]GuardedRule{}
	var denies []reach.Rule
	for _, r := range n.Rules {
		for _, g := range r.Guard {
			if _, ok := atomName[g]; !ok {
				return encoded{}, encErr("guard on an undeclared atom")
			}
		}
		switch r.Rule.Action {
		case reach.Allow:
			if (r.Rule.Src != reach.Internet && !isNode[r.Rule.Src]) || !isNode[r.Rule.Dst] || r.Rule.Src == r.Rule.Dst {
				return encoded{}, encErr("allow rule")
			}
			k := pairKey{r.Rule.Src, r.Rule.Dst}
			allows[k] = append(allows[k], r)
		case reach.Deny:
			if len(r.Guard) != 0 || len(r.Rule.Sources) != 0 ||
				(r.Rule.Src != reach.Internet && r.Rule.Src != reach.Any && !isNode[r.Rule.Src]) ||
				(r.Rule.Dst != reach.Any && !isNode[r.Rule.Dst]) {
				return encoded{}, encErr("deny rule")
			}
			denies = append(denies, r.Rule)
		default:
			return encoded{}, encErr("rule action")
		}
	}
	byKey := func(a, b GuardedRule) int {
		ka, kb := ruleKey(a.Rule)+"|"+fmt.Sprint(sortedCopy(a.Guard)), ruleKey(b.Rule)+"|"+fmt.Sprint(sortedCopy(b.Guard))
		switch {
		case ka < kb:
			return -1
		case ka > kb:
			return 1
		}
		return 0
	}
	keys := make([]pairKey, 0, len(allows))
	for k := range allows {
		slices.SortFunc(allows[k], byKey)
		keys = append(keys, k)
	}
	slices.SortFunc(denies, func(a, b reach.Rule) int {
		ka, kb := ruleKey(a), ruleKey(b)
		switch {
		case ka < kb:
			return -1
		case ka > kb:
			return 1
		}
		return 0
	})
	slices.SortFunc(keys, func(a, b pairKey) int {
		if a.src != b.src {
			if a.src < b.src {
				return -1
			}
			return 1
		}
		switch {
		case a.dst < b.dst:
			return -1
		case a.dst > b.dst:
			return 1
		}
		return 0
	})

	vars := map[pairKey]pairVars{}
	for _, k := range keys {
		v := pairVars{hop: enc.fresh(), tcp: enc.fresh(), port: enc.fresh()}
		if k.src == reach.Internet {
			v.addr, v.v4 = enc.fresh(), enc.fresh()
		}
		vars[k] = v
	}
	for _, k := range keys {
		v := vars[k]
		decl := []error{s.DeclareBool(v.hop), s.DeclareBool(v.tcp), s.DeclareBV(v.port, 16)}
		if v.addr != "" {
			decl = append(decl, s.DeclareBV(v.addr, 128), s.DeclareBool(v.v4))
		}
		if err := errors.Join(decl...); err != nil {
			return encoded{}, err
		}
	}

	// Hops: well-formed packet, allowed and not denied.
	for _, k := range keys {
		v := vars[k]
		asserts := []smt.Expr{smt.ULE(smt.BV(1, 16), smt.Sym(v.port))}
		if v.addr != "" {
			asserts = append(asserts, smt.App("=>", smt.Sym(v.v4), smt.ULE(smt.Sym(v.addr), smt.BV128(0, 0xffffffff))))
		}
		var allowed []smt.Expr
		for _, r := range allows[k] {
			term := []smt.Expr{protoIs(v, r.Rule.Proto), portIn(v, r.Rule.Ports)}
			for _, g := range sortedCopy(r.Guard) {
				term = append(term, smt.Sym(atomName[g]))
			}
			if v.addr != "" && len(r.Rule.Sources) > 0 {
				var in []smt.Expr
				sources := slices.Clone(r.Rule.Sources)
				slices.SortFunc(sources, func(a, b netip.Prefix) int {
					if c := a.Addr().Compare(b.Addr()); c != 0 {
						return c
					}
					return a.Bits() - b.Bits()
				})
				for _, p := range slices.Compact(sources) {
					in = append(in, inPrefix(v, p))
				}
				term = append(term, orOf(in))
			}
			allowed = append(allowed, andOf(term))
		}
		var denied []smt.Expr
		for _, d := range denies {
			if (d.Src == k.src || d.Src == reach.Any) && (d.Dst == k.dst || d.Dst == reach.Any) {
				denied = append(denied, smt.And(protoIs(v, d.Proto), portIn(v, d.Ports)))
			}
		}
		asserts = append(asserts, smt.Eq(smt.Sym(v.hop), smt.And(orOf(allowed), smt.Not(orOf(denied)))))
		for _, a := range asserts {
			if err := s.Assert(a); err != nil {
				return encoded{}, err
			}
		}
	}
	hopOf := func(src, dst string) smt.Expr {
		if v, ok := vars[pairKey{src, dst}]; ok {
			return smt.Sym(v.hop)
		}
		return smt.Bool(false)
	}

	// Reachability, unfolded to MaxDepth levels, plus one.
	depth := reach.DefaultLimits.MaxDepth
	var levels []map[string]string
	if transitive {
		for k := 0; k <= depth; k++ {
			level := map[string]string{}
			for _, x := range nodes {
				level[x] = enc.fresh()
				if err := s.DeclareBool(level[x]); err != nil {
					return encoded{}, err
				}
			}
			levels = append(levels, level)
		}
		for _, x := range nodes {
			if err := s.Assert(smt.Eq(smt.Sym(levels[0][x]), hopOf(reach.Internet, x))); err != nil {
				return encoded{}, err
			}
		}
		for k := 1; k <= depth; k++ {
			for _, x := range nodes {
				terms := []smt.Expr{smt.Sym(levels[k-1][x])}
				for _, m := range nodes {
					if _, ok := vars[pairKey{m, x}]; ok {
						terms = append(terms, smt.And(smt.Sym(levels[k-1][m]), hopOf(m, x)))
					}
				}
				if err := s.Assert(smt.Eq(smt.Sym(levels[k][x]), orOf(terms))); err != nil {
					return encoded{}, err
				}
			}
		}
	}

	out := encoded{atoms: atomIDs, targets: tgts, depthCheck: -1, firstTarget: 1}
	s.CheckSat() // anti-vacuity
	scope := func(e smt.Expr) error {
		if err := s.Push(); err != nil {
			return err
		}
		if err := s.Assert(e); err != nil {
			return err
		}
		s.CheckSat()
		return s.Pop()
	}
	if transitive {
		var over []smt.Expr
		for _, x := range nodes {
			over = append(over, smt.And(smt.Sym(levels[depth][x]), smt.Not(smt.Sym(levels[depth-1][x]))))
		}
		if err := scope(orOf(over)); err != nil {
			return encoded{}, err
		}
		out.depthCheck, out.firstTarget = 1, 2
	}
	for _, x := range tgts {
		var exposed []smt.Expr
		if direct {
			exposed = append(exposed, hopOf(reach.Internet, x))
		}
		if transitive {
			exposed = append(exposed, smt.Sym(levels[depth-1][x]))
		}
		if err := scope(orOf(exposed)); err != nil {
			return encoded{}, err
		}
	}
	o, err := s.Obligation()
	if err != nil {
		return encoded{}, err
	}
	out.obligation = o
	return out, nil
}

func sortedCopy(xs []string) []string {
	out := slices.Clone(xs)
	slices.Sort(out)
	return slices.Compact(out)
}
