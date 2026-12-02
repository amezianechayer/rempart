//go:build integration

package z3

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/amezianechayer/rempart/internal/validate"
	"github.com/amezianechayer/rempart/internal/verify/smt"
	"github.com/amezianechayer/rempart/scripts"
)

// The real Z3 of the lock (ADR 0017 D5), loaded by validate.LoadTools from
// the cache filled by make iac-tools, run under the full isolation.

func realZ3(t *testing.T) *Z3 {
	t.Helper()
	requireIsolation(t)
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
		t.Fatalf("LoadTools(%s): %v (run make -f Makefile iac-tools)", cache, err)
	}
	t.Cleanup(func() { _ = tc.Close() })
	z, err := New(context.Background(), tc)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return z
}

var realLimits = smt.Limits{Timeout: 10 * time.Second, MemoryMiB: 512, MaxInputBytes: 1 << 20, MaxOutputBytes: 1 << 16}

func bvScript(t *testing.T, asserts ...smt.Expr) smt.Obligation {
	t.Helper()
	s := smt.NewScript(smt.LogicQFBV)
	if err := s.DeclareBV("x0", 32); err != nil {
		t.Fatal(err)
	}
	if err := s.DeclareBool("open"); err != nil {
		t.Fatal(err)
	}
	for _, a := range asserts {
		if err := s.Assert(a); err != nil {
			t.Fatal(err)
		}
	}
	s.CheckSat()
	o, err := s.Obligation()
	if err != nil {
		t.Fatal(err)
	}
	return o
}

const header = "(set-option :produce-models true)\n(set-option :random-seed 0)\n"

// TestZ3RealSat: a satisfiable obligation gives sat and its values, the same
// on 20 runs at a fixed seed (H8).
func TestZ3RealSat(t *testing.T) {
	z := realZ3(t)
	script := bvScript(t, smt.Eq(smt.Sym("x0"), smt.BV(42, 32)), smt.Sym("open"))
	var first smt.Outcome
	for i := range 20 {
		out, err := z.Check(context.Background(), script, [][]string{{"x0", "open"}}, realLimits)
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		if i == 0 {
			first = out
			if out.Results[0] != smt.ResultSat || out.Values[0]["x0"] != "#x0000002a" || out.Values[0]["open"] != "true" {
				t.Fatalf("outcome %+v, want sat, x0 = #x0000002a, open = true", out)
			}
		} else if !reflect.DeepEqual(out, first) {
			t.Fatalf("run %d: %+v differs from run 0 %+v", i, out, first)
		}
	}
}

// TestZ3RealUnsat: a contradiction gives unsat, without values.
func TestZ3RealUnsat(t *testing.T) {
	z := realZ3(t)
	script := bvScript(t, smt.Eq(smt.Sym("x0"), smt.BV(1, 32)), smt.Eq(smt.Sym("x0"), smt.BV(2, 32)))
	for range 5 {
		out, err := z.Check(context.Background(), script, [][]string{{"x0"}}, realLimits)
		if err != nil || len(out.Results) != 1 || out.Results[0] != smt.ResultUnsat || out.Values[0] != nil {
			t.Fatalf("outcome %+v %v, want unsat without values", out, err)
		}
	}
}

// TestZ3RealUnknown: a formula outside the decidable fragments gives
// unknown, read as such.
func TestZ3RealUnknown(t *testing.T) {
	z := realZ3(t)
	// Outside the grammar of Script (reals): the raw path of the tests.
	script := []byte(header + "(set-logic ALL)\n(declare-const x Real)\n(assert (= (^ 2.0 x) 3.0))\n(check-sat)\n")
	out, err := z.check(context.Background(), script, 1, rawValues(script), nil, realLimits)
	if err != nil || len(out.Results) != 1 || out.Results[0] != smt.ResultUnknown {
		t.Fatalf("outcome %+v %v, want unknown", out, err)
	}
}

// TestZ3RealTimeout: a hard obligation stops at its delay, as a timeout,
// never as sat or unsat (T202).
func TestZ3RealTimeout(t *testing.T) {
	z := realZ3(t)
	script := []byte(header + "(set-logic ALL)\n(declare-const x Int)\n(declare-const y Int)\n(declare-const z Int)\n" +
		"(assert (> x 0))\n(assert (> y 0))\n(assert (> z 0))\n(assert (= (+ (* x x x) (* y y y)) (* z z z)))\n(check-sat)\n")
	l := realLimits
	l.Timeout = time.Second
	start := time.Now()
	out, err := z.check(context.Background(), script, 1, rawValues(script), nil, l)
	switch {
	case errors.Is(err, smt.ErrTimeout):
	case err == nil && len(out.Results) == 1 && out.Results[0] == smt.ResultTimeout:
	default:
		t.Fatalf("outcome %+v %v, want a timeout", out, err)
	}
	if d := time.Since(start); d > l.Timeout+grace+2*time.Second {
		t.Errorf("took %s, want at most the delay and its grace", d)
	}
}

// TestZ3RealMemory: an obligation over its memory bound is a solver error,
// never a result (T202).
func TestZ3RealMemory(t *testing.T) {
	z := realZ3(t)
	script := []byte(header + "(set-logic QF_BV)\n(declare-const x (_ BitVec 256))\n(declare-const y (_ BitVec 256))\n" +
		"(assert (bvugt x #x0000000000000000000000000000000000000000000000000000000000000001))\n" +
		"(assert (bvugt y #x0000000000000000000000000000000000000000000000000000000000000001))\n" +
		"(assert (= (bvmul x y) #x00000000000000000000000000000000c90fdaa22168c234c4c6628b80dc1cd1))\n(check-sat)\n")
	l := realLimits
	l.MemoryMiB = 16
	out, err := z.check(context.Background(), script, 1, rawValues(script), nil, l)
	if !errors.Is(err, smt.ErrSolver) || len(out.Results) != 0 {
		t.Fatalf("outcome %+v %v, want ErrSolver and no result", out, err)
	}
}

// TestZ3RealScopes: an obligation of one scope per target, values asked by
// a second run at the sat positions only, inside their scope (ADR 0017 D7).
func TestZ3RealScopes(t *testing.T) {
	z := realZ3(t)
	s := smt.NewScript(smt.LogicQFBV)
	if err := s.DeclareBV("n0", 128); err != nil {
		t.Fatal(err)
	}
	if err := s.Assert(smt.ULE(smt.Sym("n0"), smt.BV128(0, 10))); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint64{7, 42, 9} {
		if err := s.Push(); err != nil {
			t.Fatal(err)
		}
		if err := s.Assert(smt.Eq(smt.Sym("n0"), smt.BV128(0, v))); err != nil {
			t.Fatal(err)
		}
		s.CheckSat()
		if err := s.Pop(); err != nil {
			t.Fatal(err)
		}
	}
	o, err := s.Obligation()
	if err != nil {
		t.Fatal(err)
	}
	out, err := z.Check(context.Background(), o, [][]string{{"n0"}, {"n0"}, {"n0"}}, realLimits)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !reflect.DeepEqual(out.Results, []smt.Result{smt.ResultSat, smt.ResultUnsat, smt.ResultSat}) ||
		out.Values[0]["n0"] != "#x00000000000000000000000000000007" || out.Values[1] != nil ||
		out.Values[2]["n0"] != "#x00000000000000000000000000000009" {
		t.Fatalf("outcome %+v", out)
	}
}
