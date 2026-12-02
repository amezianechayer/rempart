//go:build integration

package z3

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/amezianechayer/rempart/internal/verify/iam"
	"github.com/amezianechayer/rempart/internal/verify/smt"
)

// The regexes are independent, fixed test data; only this package's test
// interface accepts raw SMT. Production IAM obligations stay propositional.
func TestIAMAutomataAgainstZ3(t *testing.T) {
	z := realZ3(t)
	const read = `(re.++ (str.to_re "s3:read") (re.range "a" "z"))`
	const suffix = `(re.++ (str.to_re "s3:rea") (re.* re.allchar))`
	for _, tc := range []struct {
		exclude string
		re      string
	}{
		{"s3:read?", read}, {"s3:readb", `(str.to_re "s3:readb")`},
	} {
		got, err := iam.ActionWitness([]string{"s3:Read?"}, iam.Patterns{Globs: []string{"s3:rea*"}}, []iam.Patterns{{Globs: []string{tc.exclude}}})
		if err != nil {
			t.Fatal(err)
		}
		// The action alphabet also admits digits.
		one := `(re.union (re.range "a" "z") (re.range "0" "9"))`
		reg := strings.ReplaceAll(read, `(re.range "a" "z")`, one)
		deny := strings.ReplaceAll(tc.re, `(re.range "a" "z")`, one)
		script := []byte(header + fmt.Sprintf("(set-logic ALL)\n(declare-const a String)\n(assert (and (str.in_re a %s) (str.in_re a %s) (not (str.in_re a %s))))\n(check-sat)\n", reg, suffix, deny))
		checks := 1
		if got != "" {
			script = append(script, fmt.Appendf(nil, "(assert (= a %q))\n(check-sat)\n", got)...)
			checks++
		}
		out, err := z.check(context.Background(), script, checks, rawValues(script), nil, realLimits)
		if err != nil || len(out.Results) != checks {
			t.Fatalf("Z3: %+v, %v", out, err)
		}
		want := smt.ResultUnsat
		if got != "" {
			want = smt.ResultSat
		}
		for _, r := range out.Results {
			if r != want {
				t.Fatalf("witness %q, exclude %s: Z3 %s, expected %s", got, tc.exclude, r, want)
			}
		}
	}
}
