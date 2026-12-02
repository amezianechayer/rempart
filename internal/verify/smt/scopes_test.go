package smt_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// Scopes, 128-bit vectors, reserved names and values per check (cycle 4 of
// docs/plans/M3P-P2a-formal-model.md, obligation (jw)).

func scoped(t *testing.T) *smt.Script {
	t.Helper()
	s := smt.NewScript(smt.LogicQFBV)
	for _, err := range []error{s.DeclareBV("n0", 128), s.DeclareBool("a0")} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Assert(smt.ULE(smt.Sym("n0"), smt.BV128(0, 0xffffffff))); err != nil {
		t.Fatal(err)
	}
	for _, target := range []uint64{1, 2} {
		if err := s.Push(); err != nil {
			t.Fatal(err)
		}
		if err := s.Assert(smt.Eq(smt.Sym("n0"), smt.BV128(0, target))); err != nil {
			t.Fatal(err)
		}
		s.CheckSat()
		if err := s.Pop(); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// TestScriptScopes proves D7 of ADR 0017: one scope per target (push,
// assert, check-sat, pop), rendered in order after the base assertions,
// balanced, one level deep; 128-bit vectors for addresses.
func TestScriptScopes(t *testing.T) {
	b, err := scoped(t).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	want := "(set-option :produce-models true)\n(set-option :random-seed 0)\n(set-logic QF_BV)\n" +
		"(declare-const a0 Bool)\n(declare-const n0 (_ BitVec 128))\n" +
		"(assert (bvule n0 #x000000000000000000000000ffffffff))\n" +
		"(push 1)\n(assert (= n0 #x00000000000000000000000000000001))\n(check-sat)\n(pop 1)\n" +
		"(push 1)\n(assert (= n0 #x00000000000000000000000000000002))\n(check-sat)\n(pop 1)\n"
	if string(b) != want {
		t.Fatalf("scoped script:\n%s\nwant:\n%s", b, want)
	}
	open := smt.NewScript(smt.LogicQFBV)
	if err := open.Push(); err != nil {
		t.Fatal(err)
	}
	open.CheckSat()
	if _, err := open.Bytes(); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("unbalanced scope: %v, want ErrSolver", err)
	}
	if err := open.Push(); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("nested scope: %v, want ErrSolver (one level)", err)
	}
	if err := smt.NewScript(smt.LogicQFBV).Pop(); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("pop without push: %v, want ErrSolver", err)
	}
	if err := smt.NewScript(smt.LogicQFBV).DeclareBV("n0", 129); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("width 129: %v, want ErrSolver", err)
	}
	if got := smt.BV128(1, 2); !strings.Contains(renderOne(t, got), "#x00000000000000010000000000000002") {
		t.Errorf("BV128 renders %s", renderOne(t, got))
	}
}

func renderOne(t *testing.T, e smt.Expr) string {
	t.Helper()
	s := smt.NewScript(smt.LogicQFBV)
	if err := s.DeclareBV("n0", 128); err != nil {
		t.Fatal(err)
	}
	if err := s.Assert(smt.Eq(smt.Sym("n0"), e)); err != nil {
		t.Fatal(err)
	}
	s.CheckSat()
	b, err := s.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestReservedNames proves obligation (jw): no predefined name of SMT-LIB or
// of Z3 can be declared or asked, so that a generated identifier never
// shadows nor collides with one.
func TestReservedNames(t *testing.T) {
	for _, name := range []string{
		"as", "par", "let", "match", "xor", "distinct", "ite", "pi", "e", "exp", "abs", "div", "mod", "rem",
		"to_real", "to_int", "is_int", "concat", "extract", "repeat", "zero_extend", "sign_extend",
		"bvadd", "bvsub", "bvmul", "bvneg", "bvxor", "bvshl", "bvlshr", "bvashr", "bv2nat", "bv2int", "int2bv",
		"select", "store", "const", "push", "pop", "assert", "true", "false",
	} {
		if err := smt.NewScript(smt.LogicQFBV).DeclareBool(name); !errors.Is(err, smt.ErrSolver) {
			t.Errorf("declare %q: %v, want ErrSolver", name, err)
		}
		if _, err := smt.GetValue([]string{name}); !errors.Is(err, smt.ErrSolver) {
			t.Errorf("get-value %q: %v, want ErrSolver", name, err)
		}
	}
	for _, name := range []string{"n0", "a12", "r3", "x0", "open"} {
		if err := smt.NewScript(smt.LogicQFBV).DeclareBool(name); err != nil {
			t.Errorf("declare %q: %v", name, err)
		}
	}
}

// TestObligationWithValues proves D5 and D7 of ADR 0017: the values of a
// check are asked right after it, inside its scope, only for the checks
// named; the result is sealed again, with the same checks.
func TestObligationWithValues(t *testing.T) {
	o, err := scoped(t).Obligation()
	if err != nil {
		t.Fatal(err)
	}
	v, err := o.WithValues([][]string{nil, {"n0", "a0"}})
	if err != nil {
		t.Fatal(err)
	}
	text := string(v.Text())
	second := strings.Index(text, "(assert (= n0 #x00000000000000000000000000000002))")
	gv := strings.Index(text, "(check-sat)\n(get-value (n0 a0))\n(pop 1)\n")
	if v.Checks() != 2 || second < 0 || gv < second || strings.Count(text, "get-value") != 1 {
		t.Fatalf("with values:\n%s", text)
	}
	if string(o.Text()) == text {
		t.Error("WithValues changed the original obligation")
	}
	for name, want := range map[string][][]string{
		"length":     {nil},
		"reserved":   {{"xor"}, nil},
		"empty_list": {{}, nil},
	} {
		if _, err := o.WithValues(want); !errors.Is(err, smt.ErrSolver) {
			t.Errorf("%s: %v, want ErrSolver", name, err)
		}
	}
	if _, err := (smt.Obligation{}).WithValues(nil); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("zero obligation: %v, want ErrSolver", err)
	}
	same, err := o.WithValues([][]string{nil, nil})
	if err != nil || string(same.Text()) != string(o.Text()) {
		t.Errorf("no value asked: %v, text changed", err)
	}
}
