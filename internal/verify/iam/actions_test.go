package iam

import (
	"errors"
	"path"
	"slices"
	"strings"
	"testing"
)

// The oracle enumerates the entire domain selected by these three invariants:
// service a, one to three letters from {a,b}. path.Match implements globs
// independently; none of the words or patterns contain path separators.
func TestActionAutomataExhaustive(t *testing.T) {
	inv := []string{"a:?", "a:??", "a:???"}
	var words []string
	level := []string{""}
	for range 3 {
		var next []string
		for _, prefix := range level {
			for _, c := range []string{"a", "b"} {
				next = append(next, prefix+c)
				words = append(words, "a:"+prefix+c)
			}
		}
		level = next
	}
	for _, a := range []string{"*", "a:?", "a:*a", "a:a?b", "b:*"} {
		for _, d := range []string{"a:a*", "a:?a", "a:a", "a:*b", "*"} {
			for _, na := range []bool{false, true} {
				for _, nd := range []bool{false, true} {
					allow := Patterns{Globs: []string{a}, Except: na}
					denies := []Patterns{{Globs: []string{d, "a:abb"}, Except: nd}}
					want := ""
					for _, w := range words {
						ma, _ := path.Match(a, w)
						md, _ := path.Match(d, w)
						if ma != na && (md || w == "a:abb") == nd {
							want = w
							break
						}
					}
					got, err := shortestAction(inv, allow, denies, ":ab", 1000)
					if err != nil || got != want {
						t.Fatalf("allow %+v denies %+v: %q, %v; enumeration %q", allow, denies, got, err, want)
					}
				}
			}
		}
	}
}

func TestActionWitnessBoundsAndGrammar(t *testing.T) {
	allow := Patterns{Globs: []string{"*"}}
	for _, bad := range []string{"IAM:GetKey", "a:**:b", "a:hi!", "s3:", "*\n", "a:/bad"} {
		if _, err := ActionWitness([]string{bad}, allow, nil); !errors.Is(err, ErrPattern) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	got, err := ActionWitness([]string{"IAM:PassRole", "s3:Get*"}, allow, nil)
	if err != nil || got != "s3:get" {
		t.Fatalf("shortest: %q, %v", got, err)
	}
	got, err = shortestAction([]string{"s3:Get*"}, allow, nil, actionAlphabet, 1)
	if got != "" || !errors.Is(err, ErrLimit) {
		t.Fatalf("bound returned %q, %v", got, err)
	}
	long := "iam:" + strings.Repeat("x", 75)
	got, err = ActionWitness([]string{long + "?"}, allow, []Patterns{{Globs: []string{long + "0"}}})
	if err != nil || len(got) != len(long)+1 || !strings.HasPrefix(got, long) || got == long+"0" {
		t.Fatalf("long witness: %q, %v", got, err)
	}
}

func TestIAMActionMonotonicity(t *testing.T) {
	inv := []string{"s3:Read?", "iam:PassRole"}
	rules := []Patterns{{Globs: []string{"*"}}, {Globs: []string{"iam:*"}}, {Globs: []string{"s3:Read*"}, Except: true}}
	violated := func(as, ds []Patterns) bool {
		t.Helper()
		for _, a := range as {
			w, err := ActionWitness(inv, a, ds)
			if err != nil {
				t.Fatal(err)
			}
			if w != "" {
				return true
			}
		}
		return false
	}
	for _, a := range rules {
		for _, d := range rules {
			as, ds := []Patterns{a}, []Patterns{d}
			base := violated(as, ds)
			for _, add := range rules {
				if base && !violated(append(slices.Clone(as), add), ds) {
					t.Fatal("additional Allow removed a violation")
				}
				if !base && violated(as, append(slices.Clone(ds), add)) {
					t.Fatal("known Deny introduced a violation")
				}
			}
		}
	}
}
