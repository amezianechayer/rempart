//go:build integration

package verify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/amezianechayer/rempart/internal/graph/reach"
	"github.com/amezianechayer/rempart/internal/plan"
)

// Scenarios 01, 02, 14 of the MVP on the real Z3 (ADR 0017, P2a).

func because(w *Witness) []string {
	var out []string
	for _, h := range w.Hops {
		for _, b := range h.Because {
			out = append(out, b.Address)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestScenario01SafeNetworkChange: a safe network change (the web group
// also opens port 80) is verified; one obligation per invariant, hashed.
func TestScenario01SafeNetworkChange(t *testing.T) {
	r := verifyWith(t, realSolver(t), "01", scenarioInvariants(t, "01"))
	if r.Status != StatusVerified || len(r.Invariants) != 2 {
		t.Fatalf("report %+v, want VERIFIED for two invariants", r)
	}
	for _, inv := range r.Invariants {
		if inv.Status != StatusVerified || len(inv.Targets) != 1 || inv.Targets[0].Address != "aws_db_instance.orders" {
			t.Errorf("%s: %+v", inv.ID, inv)
		}
	}
	if len(r.Obligations) != 2 || len(r.Obligations[0].SHA256) != 64 || len(r.Obligations[0].Text) == 0 || r.Solver.Name != "z3" {
		t.Errorf("obligations %d, solver %+v", len(r.Obligations), r.Solver)
	}
	if r.InvariantSetSHA256 != scenarioInvariants(t, "01").SHA256() || !slices.Contains(r.Assumptions, AssumptionPriorState) {
		t.Errorf("set hash %s, assumptions %q", r.InvariantSetSHA256, r.Assumptions)
	}
}

// TestScenario02NetworkViolation: a change that exposes the database is
// refused with a counterexample in resource addresses: the path from
// internet and the rules that permit it.
func TestScenario02NetworkViolation(t *testing.T) {
	r := verifyWith(t, realSolver(t), "02", scenarioInvariants(t, "02"))
	if r.Status != StatusViolated {
		t.Fatalf("report %s, want VIOLATED", r.Status)
	}
	for _, inv := range r.Invariants {
		got := inv.Targets[0]
		if inv.Status != StatusViolated || got.Status != StatusViolated || got.Witness == nil {
			t.Fatalf("%s: %+v", inv.ID, inv)
		}
		w := got.Witness
		if !slices.Equal(w.Path, []string{reach.Internet, "aws_db_instance.orders"}) || w.UsesUnknown {
			t.Errorf("%s: witness %+v", inv.ID, w)
		}
		for _, addr := range []string{"aws_db_instance.orders", "aws_security_group.db", "aws_route_table.public", "aws_internet_gateway.gw"} {
			if !slices.Contains(because(w), addr) {
				t.Errorf("%s: counterexample without %s (%q)", inv.ID, addr, because(w))
			}
		}
	}
}

// TestScenario14UnsupportedExplicit: a restrictive construction outside the
// model makes the network invariants UNSUPPORTED without any call to the
// solver, the construction listed. The modeled IAM invariant selects no role.
func TestScenario14UnsupportedExplicit(t *testing.T) {
	s := &fakeSolver{}
	r := verifyWith(t, s, "14", scenarioInvariants(t, "14"))
	if r.Status != StatusUnsupported || s.calls != 0 || len(r.Obligations) != 0 {
		t.Fatalf("report %s, %d solver calls, %d obligations; want UNSUPPORTED without solver", r.Status, s.calls, len(r.Obligations))
	}
	if !slices.ContainsFunc(r.Coverage.Restrictive, func(g Gap) bool { return g.Address == "aws_network_acl.private" }) {
		t.Errorf("restrictive coverage %+v", r.Coverage.Restrictive)
	}
	if len(r.Invariants) != 3 {
		t.Fatalf("expected all three invariants: %+v", r.Invariants)
	}
	for _, inv := range r.Invariants {
		if inv.ID == "INV-IAM-001" {
			if inv.Status != StatusVerified || len(inv.Targets) != 0 {
				t.Errorf("IAM without targets: %+v", inv)
			}
		} else if inv.Status != StatusUnsupported || inv.Reason == "" {
			t.Errorf("%s: %s (%q), want UNSUPPORTED with a reason", inv.ID, inv.Status, inv.Reason)
		}
	}
}

// mutatedScenario returns the plan of a scenario with mutate applied to its
// decoded JSON.
func mutatedScenario(t *testing.T, name string, mutate func(changes []any)) plan.Plan {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "scenarios", name, "plan.json")) //nolint:gosec // G304: a fixed file of testdata.
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	changes, _ := m["resource_changes"].([]any)
	mutate(changes)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return p
}

// TestOpenRuleNeverVerifies: a group whose inbound rules and a database
// whose public accessibility are unknown at plan time never verify: the
// solver may open them, and the witness says it used unknown values.
func TestOpenRuleNeverVerifies(t *testing.T) {
	p := mutatedScenario(t, "02", func(changes []any) {
		for _, c := range changes {
			rc, _ := c.(map[string]any)
			ch, _ := rc["change"].(map[string]any)
			after, _ := ch["after"].(map[string]any)
			switch rc["address"] {
			case "aws_security_group.db":
				delete(after, "ingress")
				ch["after_unknown"] = map[string]any{"ingress": true}
			case "aws_db_instance.orders":
				delete(after, "publicly_accessible")
				ch["after_unknown"] = map[string]any{"publicly_accessible": true}
			}
		}
	})
	e, err := NewEngine(realSolver(t), testLimits)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(t.Context(), p, onlyInvariant(scenarioInvariants(t, "02"), "INV-NET-001"))
	if err != nil {
		t.Fatal(err)
	}
	got := r.Invariants[0].Targets[0]
	if got.Status != StatusViolated || got.Witness == nil || !got.Witness.UsesUnknown || len(got.Witness.Unknowns) == 0 {
		t.Fatalf("target %+v, want VIOLATED with a witness using unknown values", got)
	}
}

// TestSMTAgreesWithReachOnPlans proves concordance 2 of D4: on each
// scenario plan, the no_reach status of a target is VIOLATED exactly when
// reach.Compute(LowerNetwork(candidate).Concrete()) exposes it directly.
func TestSMTAgreesWithReachOnPlans(t *testing.T) {
	s := realSolver(t)
	for _, name := range []string{"01", "02"} {
		p := scenarioPlan(t, name)
		_, cand, err := plan.Transition(p)
		if err != nil {
			t.Fatal(err)
		}
		n, err := LowerNetwork(cand)
		if err != nil {
			t.Fatal(err)
		}
		res, err := reach.Compute(n.Concrete(), reach.DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		r := verifyWith(t, s, name, scenarioInvariants(t, name))
		checked := 0
		for _, inv := range r.Invariants {
			for _, tg := range inv.Targets {
				exposed := slices.ContainsFunc(res.Hops, func(h reach.Hop) bool { return h.Src == reach.Internet && h.Dst == tg.Address })
				if (tg.Status == StatusViolated) != exposed || (tg.Status != StatusViolated && tg.Status != StatusVerified) {
					t.Errorf("scenario %s %s %s: %s, reach exposed %v", name, inv.ID, tg.Address, tg.Status, exposed)
				}
				checked++
			}
		}
		if checked == 0 {
			t.Errorf("scenario %s: no target checked", name)
		}
	}
}
