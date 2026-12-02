//go:build integration

package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/amezianechayer/rempart/internal/design"
	graphdomain "github.com/amezianechayer/rempart/internal/graph/domain"
	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/intent"
	"github.com/amezianechayer/rempart/internal/validate"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
	"github.com/amezianechayer/rempart/internal/verify/adapters/z3"
	"github.com/amezianechayer/rempart/internal/verify/smt"
	"github.com/amezianechayer/rempart/scripts"
)

// Concordance of the SMT encoding with reach (ADR 0017 D4, concordance 1).

func TestMain(m *testing.M) {
	toolexec.MaybeHelper()
	os.Exit(m.Run())
}

func realSolver(t *testing.T) smt.Solver {
	t.Helper()
	if iso := toolexec.Probe(context.Background()); iso.Level != toolexec.LevelFull {
		if os.Getenv("REMPART_REQUIRE_SANDBOX") == "1" {
			t.Fatalf("isolation unavailable (%s) and REMPART_REQUIRE_SANDBOX=1", iso.Reason)
		}
		t.Skipf("isolation unavailable: %s", iso.Reason)
	}
	cache := os.Getenv("REMPART_IAC_CACHE")
	if cache == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		cache = filepath.Join(home, ".cache", "rempart", "iac-tools")
	}
	tc, err := validate.LoadTools(scripts.IaCToolsLock, cache, "z3")
	if err != nil {
		t.Fatalf("LoadTools: %v (run make -f Makefile iac-tools)", err)
	}
	t.Cleanup(func() { _ = tc.Close() })
	s, err := z3.New(context.Background(), tc)
	if err != nil {
		t.Fatalf("z3.New: %v", err)
	}
	return s
}

var concordanceLimits = smt.Limits{Timeout: 30 * time.Second, MemoryMiB: 512, MaxInputBytes: 4 << 20, MaxOutputBytes: 1 << 20}

type corpusModel struct {
	name  string
	model reach.Model
}

// fixedModels are the fixed cases of reach, read from its own testdata.
func fixedModels(t *testing.T) []corpusModel {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "graph", "reach", "testdata", "models", "*.json"))
	if err != nil || len(files) < 10 {
		t.Fatalf("corpus of reach: %d files, %v", len(files), err)
	}
	var out []corpusModel
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // G304: a fixed file of the corpus.
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Name  string       `json:"name"`
			Nodes []string     `json:"nodes"`
			Rules []reach.Rule `json:"rules"`
		}
		if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&m); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out = append(out, corpusModel{"fixed/" + m.Name, reach.Model{Nodes: m.Nodes, Rules: m.Rules}})
	}
	return out
}

// designModels are FromGraph of the reference scenario and of the designs
// of internal/design/testdata.
func designModels(t *testing.T) []corpusModel {
	t.Helper()
	irs := []string{filepath.Join("..", "intent", "testdata", "reference-ir.json")}
	more, err := filepath.Glob(filepath.Join("..", "design", "testdata", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	irs = append(irs, more...)
	var out []corpusModel
	for _, f := range irs {
		raw, err := os.ReadFile(f) //nolint:gosec // G304: a fixed file of testdata.
		if err != nil {
			t.Fatal(err)
		}
		ir, err := intent.ParseIR(raw)
		if err != nil {
			continue // not an intent document
		}
		g, _, err := design.Build(ir, design.Options{})
		if err != nil {
			continue // a design refused by construction has no graph
		}
		m, err := reach.FromGraph(graphdomain.FactsOf(g))
		if err != nil {
			t.Fatalf("%s: FromGraph: %v", f, err)
		}
		out = append(out, corpusModel{"design/" + filepath.Base(f), m})
	}
	if len(out) == 0 || out[0].name != "design/reference-ir.json" {
		t.Fatalf("design graphs %d, want the reference graph first", len(out))
	}
	return out
}

// Generator copied from the oracle of reach (the generation is not a
// definition): nodes, allow and deny rules, sources of both families.
var concordancePool = []string{
	"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9", "10.1.0.0/16",
	"192.0.2.0/24", "192.0.3.0/24", "198.51.100.7/32", "::/0", "2001:db8::/32", "2001:db8::/33", "2001:db8:8000::/33",
}

func drawModel(r *rand.Rand) reach.Model {
	nodes := make([]string, 2+r.IntN(11))
	for i := range nodes {
		nodes[i] = fmt.Sprintf("n%02d", i)
	}
	rules := make([]reach.Rule, r.IntN(41))
	for i := range rules {
		action := reach.Allow
		if r.IntN(10) >= 7 {
			action = reach.Deny
		}
		ru := reach.Rule{Action: action, Proto: []reach.Proto{reach.TCP, reach.UDP}[r.IntN(2)]}
		dsts := slices.Clone(nodes)
		if action == reach.Deny {
			dsts = append(dsts, reach.Any)
		}
		ru.Dst = dsts[r.IntN(len(dsts))]
		srcs := []string{reach.Internet}
		if action == reach.Deny {
			srcs = append(srcs, reach.Any)
		}
		srcs = slices.DeleteFunc(append(srcs, nodes...), func(s string) bool { return s == ru.Dst })
		if action == reach.Allow && r.IntN(3) == 0 {
			ru.Src = reach.Internet
		} else {
			ru.Src = srcs[r.IntN(len(srcs))]
		}
		from := 1 + r.IntN(64)
		ru.Ports = reach.PortRange{From: uint16(from), To: uint16(from + r.IntN(65-from))} //nolint:gosec // bounded by 64
		if action == reach.Allow && ru.Src == reach.Internet && r.IntN(2) == 0 {
			for range 1 + r.IntN(3) {
				ru.Sources = append(ru.Sources, netip.MustParsePrefix(concordancePool[r.IntN(len(concordancePool))]))
			}
			slices.SortFunc(ru.Sources, func(a, b netip.Prefix) int {
				if c := a.Addr().Compare(b.Addr()); c != 0 {
					return c
				}
				return a.Bits() - b.Bits()
			})
			ru.Sources = slices.Compact(ru.Sources)
		}
		rules[i] = ru
	}
	return reach.Model{Nodes: nodes, Rules: rules}
}

// asNetwork is a reach model as a lowered network without atoms.
func asNetwork(m reach.Model) Network {
	n := Network{Nodes: slices.Clone(m.Nodes)}
	for _, r := range m.Rules {
		n.Rules = append(n.Rules, GuardedRule{Rule: r})
	}
	return n
}

// agreeOn checks one model: for each node, the SMT direct and transitive
// exposures equal those of reach.Compute; the bound check is sat exactly
// when reach reports ErrGraphTooLarge.
func agreeOn(t *testing.T, s smt.Solver, c corpusModel) {
	t.Helper()
	res, rerr := reach.Compute(c.model, reach.DefaultLimits)
	if rerr != nil && !errors.Is(rerr, reach.ErrGraphTooLarge) {
		t.Fatalf("%s: reach.Compute: %v", c.name, rerr)
	}
	if len(c.model.Nodes) == 0 {
		return
	}
	n := asNetwork(c.model)
	for _, path := range []string{pathDirect, pathTransitive} {
		e, err := encodeNetwork(n, c.model.Nodes, []string{path})
		if err != nil {
			t.Fatalf("%s %s: encodeNetwork: %v", c.name, path, err)
		}
		out, err := s.Check(context.Background(), e.obligation, nil, concordanceLimits)
		if err != nil {
			t.Errorf("%s %s: Check: %v", c.name, path, err)
			continue
		}
		if out.Results[0] != smt.ResultSat {
			t.Errorf("%s %s: anti-vacuity %s", c.name, path, out.Results[0])
			continue
		}
		if e.depthCheck >= 0 {
			over := out.Results[e.depthCheck] == smt.ResultSat
			if over != (rerr != nil) {
				t.Errorf("%s: bound check %s, reach error %v", c.name, out.Results[e.depthCheck], rerr)
				continue
			}
			if over {
				continue
			}
		}
		if rerr != nil {
			continue
		}
		for i, x := range e.targets {
			got := out.Results[e.firstTarget+i]
			if got != smt.ResultSat && got != smt.ResultUnsat {
				t.Errorf("%s %s %s: %s", c.name, path, x, got)
				continue
			}
			want := slices.ContainsFunc(res.FromInternet, func(p reach.Path) bool { return p.Target == x })
			if path == pathDirect {
				want = slices.ContainsFunc(res.Hops, func(h reach.Hop) bool { return h.Src == reach.Internet && h.Dst == x })
			}
			if (got == smt.ResultSat) != want {
				t.Errorf("%s %s %s: SMT %s, reach exposed %v", c.name, path, x, got, want)
			}
		}
	}
}

// TestSMTAgreesWithReach proves concordance 1 of D4 (ADR 0017): on every
// model of the corpus (the fixed cases of reach, FromGraph of the reference
// and design graphs, 200 draws of the generator of its oracle), the SMT
// encoding and reach.Compute give the same direct and transitive targets.
func TestSMTAgreesWithReach(t *testing.T) {
	s := realSolver(t)
	corpus := append(fixedModels(t), designModels(t)...)
	r := rand.New(rand.NewPCG(2026, 12)) //nolint:gosec // G404: reproducible draws of a test.
	for i := range 200 {
		corpus = append(corpus, corpusModel{fmt.Sprintf("draw/%03d", i), drawModel(r)})
	}
	for _, c := range corpus {
		agreeOn(t, s, c)
	}
	t.Logf("%d models agree", len(corpus))
}
