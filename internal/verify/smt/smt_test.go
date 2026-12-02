package smt_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/verify/smt"
)

func sample(t *testing.T, order []string) []byte {
	t.Helper()
	s := smt.NewScript(smt.LogicQFBV)
	for _, n := range order {
		if err := s.DeclareBV(n, 32); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeclareBool("open"); err != nil {
		t.Fatal(err)
	}
	if err := s.Assert(smt.And(smt.Sym("open"), smt.ULE(smt.Sym("x0"), smt.BV(0xffff, 32)), smt.Eq(smt.Sym("x1"), smt.BV(42, 32)))); err != nil {
		t.Fatal(err)
	}
	s.CheckSat()
	b, err := s.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestScriptDeterministic proves D5 and D7 of ADR 0017: the same obligation
// is the same text, whatever the order of declaration, with the fixed
// options (models, null random seed) and the declared logic first.
func TestScriptDeterministic(t *testing.T) {
	a := sample(t, []string{"x0", "x1"})
	b := sample(t, []string{"x1", "x0"})
	if string(a) != string(b) {
		t.Fatalf("same obligation, different texts:\n%s\n---\n%s", a, b)
	}
	want := "(set-option :produce-models true)\n(set-option :random-seed 0)\n(set-logic QF_BV)\n"
	if !strings.HasPrefix(string(a), want) {
		t.Errorf("header:\n%s\nwant prefix:\n%s", a, want)
	}
	for _, line := range []string{
		"(declare-const open Bool)",
		"(declare-const x0 (_ BitVec 32))",
		"(declare-const x1 (_ BitVec 32))",
		"(assert (and open (bvule x0 #x0000ffff) (= x1 #x0000002a)))",
		"(check-sat)",
	} {
		if !strings.Contains(string(a), line+"\n") {
			t.Errorf("text without %q:\n%s", line, a)
		}
	}
	if strings.Index(string(a), "(declare-const open") > strings.Index(string(a), "(declare-const x0") {
		t.Error("declarations not sorted by name")
	}
}

// TestScriptRefusesForeignSymbols: only generated identifiers, declared
// once, and operators of the closed list reach the text; nothing of a plan
// (a name with a parenthesis, a quote, a bar, a space, a command) can.
func TestScriptRefusesForeignSymbols(t *testing.T) {
	for _, name := range []string{"", "X", "a b", "a(b", "a)b", "|a|", "a\"b", "(assert false)", "a;b", "0a", strings.Repeat("a", 65), "true", "false"} {
		s := smt.NewScript(smt.LogicQFBV)
		if err := s.DeclareBV(name, 32); err == nil {
			t.Errorf("declared %q, want refused", name)
		}
	}
	s := smt.NewScript(smt.LogicQFBV)
	if err := s.DeclareBool("a"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeclareBool("a"); err == nil {
		t.Error("declared twice, want refused")
	}
	if err := s.Assert(smt.Sym("undeclared")); err == nil {
		t.Error("undeclared symbol asserted, want refused")
	}
	if err := s.Assert(smt.App("push", smt.Sym("a"))); err == nil {
		t.Error("operator outside the closed list, want refused")
	}
	if err := s.Assert(smt.App("and")); err == nil {
		t.Error("operator without its operands, want refused")
	}
	if err := s.DeclareBV("w", 0); err == nil {
		t.Error("bit-vector of width 0, want refused")
	}
	if err := s.Assert(smt.BV(1<<40, 32)); err == nil {
		t.Error("literal wider than its width, want refused")
	}
	if _, err := smt.NewScript("QF_EVIL").Bytes(); err == nil {
		t.Error("logic outside the closed list, want refused")
	}
	empty := smt.NewScript(smt.LogicQFBV)
	if _, err := empty.Bytes(); err == nil {
		t.Error("script without check-sat, want refused")
	}
}

// TestParseOutcomeStrict proves the strict reading of D5: exactly the
// expected lines, a get-value block of the expected identifiers in order
// after a sat result only; any other byte, an error line, a missing or an
// extra line is an error.
func TestParseOutcomeStrict(t *testing.T) {
	ok := map[string]struct {
		out    string
		checks int
		want   [][]string
		result []smt.Result
		values []map[string]string
	}{
		"sat":          {"sat\n", 1, nil, []smt.Result{smt.ResultSat}, nil},
		"unsat":        {"unsat\n", 1, nil, []smt.Result{smt.ResultUnsat}, nil},
		"unknown":      {"unknown\n", 1, nil, []smt.Result{smt.ResultUnknown}, nil},
		"timeout":      {"timeout\n", 1, nil, []smt.Result{smt.ResultTimeout}, nil},
		"two_checks":   {"unsat\nsat\n", 2, nil, []smt.Result{smt.ResultUnsat, smt.ResultSat}, nil},
		"values":       {"sat\n((x0 #x0000002a)\n (open true))\n", 1, [][]string{{"x0", "open"}}, []smt.Result{smt.ResultSat}, []map[string]string{{"x0": "#x0000002a", "open": "true"}}},
		"values_one":   {"sat\n((open false))\n", 1, [][]string{{"open"}}, []smt.Result{smt.ResultSat}, []map[string]string{{"open": "false"}}},
		"values_bvlit": {"sat\n((x0 (_ bv42 32)))\n", 1, [][]string{{"x0"}}, []smt.Result{smt.ResultSat}, []map[string]string{{"x0": "(_ bv42 32)"}}},
	}
	for name, c := range ok {
		t.Run(name, func(t *testing.T) {
			got, err := smt.ParseOutcome([]byte(c.out), c.checks, c.want)
			if err != nil {
				t.Fatalf("ParseOutcome: %v", err)
			}
			if len(got.Results) != len(c.result) {
				t.Fatalf("results %v, want %v", got.Results, c.result)
			}
			for i := range c.result {
				if got.Results[i] != c.result[i] {
					t.Errorf("result %d %q, want %q", i, got.Results[i], c.result[i])
				}
			}
			for i, w := range c.values {
				for k, v := range w {
					if got.Values[i][k] != v {
						t.Errorf("value %s = %q, want %q", k, got.Values[i][k], v)
					}
				}
			}
		})
	}
	bad := map[string]struct {
		out    string
		checks int
		want   [][]string
	}{
		"empty":             {"", 1, nil},
		"missing_line":      {"sat\n", 2, nil},
		"extra_line":        {"sat\nunsat\n", 1, nil},
		"error_line":        {"(error \"line 3 column 1: invalid command\")\nsat\n", 1, nil},
		"error_after":       {"sat\n(error \"x\")\n", 1, nil},
		"other_word":        {"SAT\n", 1, nil},
		"spaces":            {" sat\n", 1, nil},
		"no_newline":        {"sat", 1, nil},
		"crlf":              {"sat\r\n", 1, nil},
		"values_after_un":   {"unsat\n((x0 #x00000001))\n", 1, [][]string{{"x0"}}},
		"values_missing":    {"sat\n", 1, [][]string{{"x0"}}},
		"values_other_sym":  {"sat\n((x9 #x00000001))\n", 1, [][]string{{"x0"}}},
		"values_order":      {"sat\n((open true)\n (x0 #x00000001))\n", 1, [][]string{{"x0", "open"}}},
		"values_extra":      {"sat\n((x0 #x00000001)\n (open true))\n", 1, [][]string{{"x0"}}},
		"values_bad_value":  {"sat\n((x0 hello))\n", 1, [][]string{{"x0"}}},
		"values_nested":     {"sat\n((x0 (bvadd #x1 #x2)))\n", 1, [][]string{{"x0"}}},
		"values_unbalanced": {"sat\n((x0 #x00000001)\n", 1, [][]string{{"x0"}}},
		"nul_byte":          {"sat\n\x00", 1, nil},
	}
	for name, c := range bad {
		t.Run("bad_"+name, func(t *testing.T) {
			if _, err := smt.ParseOutcome([]byte(c.out), c.checks, c.want); !errors.Is(err, smt.ErrSolver) {
				t.Errorf("ParseOutcome(%q) err %v, want ErrSolver", c.out, err)
			}
		})
	}
}

// TestOutcomeNeverVerifiedByDefault: the zero values, an empty output and
// any error never read as unsat (the only result that can lead to a
// verified invariant, P2); a timeout is its own result.
func TestOutcomeNeverVerifiedByDefault(t *testing.T) {
	var zero smt.Outcome
	if len(zero.Results) != 0 {
		t.Fatal("zero outcome has results")
	}
	var r smt.Result
	if r == smt.ResultUnsat {
		t.Error("the zero result is unsat")
	}
	if got, err := smt.ParseOutcome(nil, 1, nil); err == nil || len(got.Results) != 0 {
		t.Errorf("nil output: %+v %v, want an error and no result", got, err)
	}
	if got, err := smt.ParseOutcome([]byte("unsat\n"), 0, nil); err == nil || len(got.Results) != 0 {
		t.Errorf("no check expected: %+v %v, want an error", got, err)
	}
	if got, err := smt.ParseOutcome([]byte("unsat\n(error \"x\")\n"), 1, nil); err == nil || len(got.Results) != 0 {
		t.Errorf("unsat then error: %+v %v, want an error and no result", got, err)
	}
	if !errors.Is(smt.ErrTimeout, smt.ErrTimeout) || errors.Is(smt.ErrTimeout, smt.ErrSolver) {
		t.Error("ErrTimeout and ErrSolver must be distinct")
	}
}

// TestObligationSealed proves obligation (jr): the solver takes a sealed
// obligation that only Script produces; its text is the rendered script and
// is never shared with the caller; the zero obligation has no check.
func TestObligationSealed(t *testing.T) {
	s := smt.NewScript(smt.LogicQFBV)
	if err := s.DeclareBV("x0", 32); err != nil {
		t.Fatal(err)
	}
	if err := s.Assert(smt.Eq(smt.Sym("x0"), smt.BV(1, 32))); err != nil {
		t.Fatal(err)
	}
	s.CheckSat()
	s.CheckSat()
	o, err := s.Obligation()
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(o.Text()) != string(b) || o.Checks() != 2 {
		t.Fatalf("obligation %q with %d checks, want the script text and 2 checks", o.Text(), o.Checks())
	}
	o.Text()[0] = 'X'
	if string(o.Text()) != string(b) {
		t.Error("the text of an obligation is shared with its caller")
	}
	var zero smt.Obligation
	if zero.Checks() != 0 || zero.Text() != nil {
		t.Errorf("zero obligation: %d checks, text %q", zero.Checks(), zero.Text())
	}
	if _, err := smt.NewScript(smt.LogicQFBV).Obligation(); !errors.Is(err, smt.ErrSolver) {
		t.Errorf("obligation without check-sat: %v, want ErrSolver", err)
	}
}
