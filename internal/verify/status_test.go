package verify

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// Statuses (ADR 0017 D8, cycle 6 of docs/plans/M3P-P2a-formal-model.md).

// fakeSolver answers the results it is given, and "true" for every value
// asked at a sat check.
type fakeSolver struct {
	results []smt.Result
	err     error
	calls   int
}

func (f *fakeSolver) Check(_ context.Context, o smt.Obligation, want [][]string, _ smt.Limits) (smt.Outcome, error) {
	f.calls++
	if f.err != nil {
		return smt.Outcome{}, f.err
	}
	if len(f.results) != o.Checks() {
		return smt.Outcome{}, smt.ErrSolver
	}
	out := smt.Outcome{Results: slices.Clone(f.results), Values: make([]map[string]string, o.Checks())}
	for i, w := range want {
		if w != nil && f.results[i] == smt.ResultSat {
			out.Values[i] = map[string]string{}
			for _, n := range w {
				out.Values[i][n] = "true"
			}
		}
	}
	return out, nil
}

func (f *fakeSolver) Info() smt.SolverInfo {
	return smt.SolverInfo{Name: "fake", Version: "0", SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
}

var testLimits = smt.Limits{Timeout: 10 * time.Second, MemoryMiB: 512, MaxInputBytes: 4 << 20, MaxOutputBytes: 1 << 20}

func scenarioPlan(t *testing.T, name string) plan.Plan {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "scenarios", name, "plan.json")) //nolint:gosec // G304: a fixed file of testdata.
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(raw)
	if err != nil {
		t.Fatalf("scenario %s: Decode: %v", name, err)
	}
	return p
}

func scenarioInvariants(t *testing.T, name string) InvariantSet {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "scenarios", name, "invariants.json")) //nolint:gosec // G304: a fixed file of testdata.
	if err != nil {
		t.Fatal(err)
	}
	set, err := LoadInvariants(raw)
	if err != nil {
		t.Fatalf("scenario %s: LoadInvariants: %v", name, err)
	}
	return set
}

// onlyInvariant keeps one approved invariant of set.
func onlyInvariant(set InvariantSet, id string) InvariantSet {
	set.Approved = slices.DeleteFunc(slices.Clone(set.Approved), func(inv Invariant) bool { return inv.ID != id })
	return set
}

func verifyWith(t *testing.T, s smt.Solver, scenario string, set InvariantSet) Report {
	t.Helper()
	e, err := NewEngine(s, testLimits)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	r, err := e.Verify(context.Background(), scenarioPlan(t, scenario), set)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return r
}

// TestStatusMapping proves D8 of ADR 0017: unsat is VERIFIED, sat VIOLATED
// with a witness confirmed by reach, unknown UNKNOWN, both forms of the
// delay TIMEOUT (obligation (jx)), anything else ERROR; an anti-vacuity
// other than sat never verifies; a witness reach does not confirm is an
// ERROR; the aggregate is the worst status in the closed order.
func TestStatusMapping(t *testing.T) {
	set := onlyInvariant(scenarioInvariants(t, "02"), "INV-NET-001") // direct: anti-vacuity, then one target
	sat, unsat, unknown, timeout := smt.ResultSat, smt.ResultUnsat, smt.ResultUnknown, smt.ResultTimeout
	cases := []struct {
		name     string
		scenario string
		solver   *fakeSolver
		want     Status
	}{
		{"unsat_verified", "02", &fakeSolver{results: []smt.Result{sat, unsat}}, StatusVerified},
		{"sat_violated", "02", &fakeSolver{results: []smt.Result{sat, sat}}, StatusViolated},
		{"unknown", "02", &fakeSolver{results: []smt.Result{sat, unknown}}, StatusUnknown},
		{"solver_timeout", "02", &fakeSolver{results: []smt.Result{sat, timeout}}, StatusTimeout},
		{"run_timeout", "02", &fakeSolver{err: smt.ErrTimeout}, StatusTimeout},
		{"solver_error", "02", &fakeSolver{err: smt.ErrSolver}, StatusError},
		{"other_error", "02", &fakeSolver{err: errors.New("boom")}, StatusError},
		{"anti_vacuity_unsat", "02", &fakeSolver{results: []smt.Result{unsat, unsat}}, StatusError},
		{"anti_vacuity_unknown", "02", &fakeSolver{results: []smt.Result{unknown, unsat}}, StatusUnknown},
		{"anti_vacuity_timeout", "02", &fakeSolver{results: []smt.Result{timeout, unsat}}, StatusTimeout},
		{"witness_not_confirmed", "01", &fakeSolver{results: []smt.Result{sat, sat}}, StatusError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := verifyWith(t, c.solver, c.scenario, set)
			if len(r.Invariants) != 1 || len(r.Invariants[0].Targets) != 1 {
				t.Fatalf("report %+v, want one invariant with one target", r)
			}
			got := r.Invariants[0].Targets[0]
			if got.Address != "aws_db_instance.orders" || got.Status != c.want || r.Invariants[0].Status != c.want || r.Status != c.want {
				t.Fatalf("target %+v, invariant %s, report %s; want %s", got, r.Invariants[0].Status, r.Status, c.want)
			}
			if c.solver.calls != 1 {
				t.Errorf("%d solver calls, want 1", c.solver.calls)
			}
			if (got.Witness != nil) != (c.want == StatusViolated) {
				t.Errorf("witness %+v with status %s", got.Witness, c.want)
			}
			if r.Invariants[0].Status != StatusVerified && r.Invariants[0].Status != StatusViolated && r.Invariants[0].Reason == "" {
				t.Errorf("status %s without reason", r.Invariants[0].Status)
			}
		})
	}

	t.Run("worst", func(t *testing.T) {
		order := []Status{StatusViolated, StatusError, StatusTimeout, StatusUnknown, StatusUnsupported, StatusVerified}
		for i, a := range order {
			for j, b := range order {
				if got, want := Worst(a, b), order[min(i, j)]; got != want {
					t.Errorf("Worst(%s, %s) = %s, want %s", a, b, got, want)
				}
			}
		}
	})

	t.Run("no_target_is_verified", func(t *testing.T) {
		raw := []byte(`{"schema_version":"1","tenant_id":"acme","invariants":[{"id":"INV-NET-009","version":1,"kind":"no_reach","status":"approved","params":{"targets":{"addresses":["aws_instance.absent"]},"paths":["direct"]}}]}`)
		none, err := LoadInvariants(raw)
		if err != nil {
			t.Fatal(err)
		}
		s := &fakeSolver{}
		r := verifyWith(t, s, "01", none)
		if r.Status != StatusVerified || r.Invariants[0].Targets == nil || len(r.Invariants[0].Targets) != 0 || s.calls != 0 {
			t.Errorf("no target: %+v, %d calls; want VERIFIED with targets [] and no solver call", r.Invariants[0], s.calls)
		}
	})

	t.Run("engine_refuses_bad_input", func(t *testing.T) {
		if _, err := NewEngine(nil, testLimits); err == nil {
			t.Error("nil solver accepted")
		}
		if _, err := NewEngine(&fakeSolver{}, smt.Limits{}); err == nil {
			t.Error("zero limits accepted")
		}
	})
}
