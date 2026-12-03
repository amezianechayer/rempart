//go:build integration

package z3

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/verify"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// Keep the production compiler and the exact sealed obligation. Only the
// invocation's deterministic Z3 resource budget is reduced in this test.
type oneStepZ3 struct{ *Z3 }

func (z oneStepZ3) Check(ctx context.Context, o smt.Obligation, _ [][]string, l smt.Limits) (smt.Outcome, error) {
	res, err := z.run(ctx, o.Text(), []string{"-smt2", "rlimit=1", "-T:10", "-memory:512", obligationFile}, l.Timeout, l.MaxOutputBytes)
	if err != nil {
		return smt.Outcome{}, err
	}
	return smt.ParseOutcome(res.Stdout, o.Checks(), nil)
}

func TestScenario05UnknownStatus(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "scenarios", "05", name)) //nolint:gosec // G304: two fixed test fixture names.
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	p, err := plan.Decode(read("plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	set, err := verify.LoadInvariants(read("invariants.json"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := verify.NewEngine(oneStepZ3{realZ3(t)}, smt.Limits{Timeout: 10 * time.Second, MemoryMiB: 512, MaxInputBytes: 4 << 20, MaxOutputBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Verify(t.Context(), p, set)
	if err != nil || r.Status != verify.StatusUnknown || len(r.Obligations) != 1 || r.Invariants[0].Reason != verify.ReasonUnknown {
		t.Fatalf("real solver resource limit: %+v, %v", r, err)
	}
}
