package archtest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// Rules of the Trust Core (ADR 0017, section "Règles d'architecture").

// trustCoreRoots are the trees that must never reach internal/llm.
var trustCoreRoots = []string{"internal/verify", "internal/evidence", "internal/apply", "internal/runner"}

func ruleNamed(t *testing.T, name string) Rule {
	t.Helper()
	for _, r := range DefaultRules(modulePath) {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("rule %s missing from DefaultRules", name)
	return Rule{}
}

func loadRepoPackages(t *testing.T) []Package {
	t.Helper()
	dir, fsys := repoRoot(t)
	trackSources(t, fsys)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pkgs, err := LoadPackages(ctx, dir)
	if err != nil {
		t.Fatalf("LoadPackages: %v", err)
	}
	return pkgs
}

// underRoots returns the import paths of pkgs inside one of the roots.
func underRoots(pkgs []Package, roots []string) []string {
	var out []string
	for _, p := range pkgs {
		for _, r := range roots {
			full := modulePath + "/" + r
			if p.ImportPath == full || strings.HasPrefix(p.ImportPath, full+"/") {
				out = append(out, p.ImportPath)
				break
			}
		}
	}
	return out
}

// TestTrustCoreNoLLM proves rule trust-core-no-llm (ADR 0017): no package of
// internal/verify, internal/evidence, internal/apply or internal/runner
// depends, directly or transitively, on internal/llm.
func TestTrustCoreNoLLM(t *testing.T) {
	const m = modulePath
	r := ruleNamed(t, "trust-core-no-llm")
	from := []string{m + "/internal/verify/...", m + "/internal/evidence/...", m + "/internal/apply/...", m + "/internal/runner/..."}
	if r.Kind != Restrict || !slices.Equal(r.From, from) || !slices.Equal(r.Targets, []string{m + "/internal/llm/..."}) || len(r.AllowedTargets) != 0 || len(r.ExceptFrom) != 0 {
		t.Fatalf("rule trust-core-no-llm = %+v", r)
	}

	t.Run("negative_controls", func(t *testing.T) {
		pkgs := []Package{
			{ImportPath: m + "/internal/verify", Imports: []string{m + "/internal/llm"}},
			{ImportPath: m + "/internal/evidence/x", Imports: []string{m + "/internal/graph"}},
			{ImportPath: m + "/internal/graph", Imports: []string{m + "/internal/llm/redact"}},
			{ImportPath: m + "/internal/llm/redact", Imports: []string{"strings"}},
			{ImportPath: m + "/internal/loops", Imports: []string{m + "/internal/llm"}},
		}
		if got := Check(m, pkgs, []Rule{r}); len(got) != 1 || got[0].Importer != m+"/internal/verify" {
			t.Errorf("direct: %s, want internal/verify only", formatViolations(got))
		}
		// Transitive: internal/evidence/x reaches internal/llm/redact
		// through internal/graph; internal/loops is outside the Trust Core.
		got := Closure(m, pkgs, []string{m + "/internal/evidence/x"})
		if !slices.Contains(got, m+"/internal/llm/redact") || !slices.Contains(got, m+"/internal/graph") || slices.Contains(got, m+"/internal/loops") {
			t.Errorf("Closure = %q, want graph and llm/redact, not loops", got)
		}
		if got := Closure(m, pkgs, []string{m + "/internal/llm/redact"}); !slices.Equal(got, []string{m + "/internal/llm/redact"}) {
			t.Errorf("Closure of a leaf = %q, want the leaf itself", got)
		}
		if got := Closure(m, pkgs, []string{m + "/absent"}); got != nil {
			t.Errorf("Closure of an unknown root = %q, want nil", got)
		}
	})

	pkgs := loadRepoPackages(t)
	roots := underRoots(pkgs, trustCoreRoots)
	if !slices.Contains(roots, m+"/internal/verify/adapters/z3") || !slices.Contains(roots, m+"/internal/verify/smt") {
		t.Fatalf("Trust Core packages = %q, want internal/verify/smt and adapters/z3 among them", roots)
	}
	if v := Check(m, pkgs, []Rule{r}); len(v) != 0 {
		t.Errorf("direct violations: %s", formatViolations(v))
	}
	for _, p := range Closure(m, pkgs, roots) {
		if p == m+"/internal/llm" || strings.HasPrefix(p, m+"/internal/llm/") {
			t.Errorf("the Trust Core reaches %s", p)
		}
	}
}

// TestVerifyNoCloud proves rule verify-no-cloud (ADR 0017): internal/verify
// imports no cloud SDK and no net/http, and no in-module package it reaches
// imports a cloud SDK.
func TestVerifyNoCloud(t *testing.T) {
	const m = modulePath
	r := ruleNamed(t, "verify-no-cloud")
	targets := []string{"github.com/aws/...", "github.com/Azure/...", "net/http/..."}
	if r.Kind != Restrict || !slices.Equal(r.From, []string{m + "/internal/verify/..."}) || !slices.Equal(r.Targets, targets) || len(r.AllowedTargets) != 0 || len(r.ExceptFrom) != 0 {
		t.Fatalf("rule verify-no-cloud = %+v", r)
	}

	t.Run("negative_controls", func(t *testing.T) {
		pkgs := []Package{
			{ImportPath: m + "/internal/verify/smt", Imports: []string{"net/http"}},
			{ImportPath: m + "/internal/verify/adapters/z3", Imports: []string{"github.com/aws/aws-sdk-go-v2/service/ec2"}},
			{ImportPath: m + "/internal/verify/x", Imports: []string{"github.com/Azure/azure-sdk-for-go/sdk/azcore", "net/http/httptest"}},
			{ImportPath: m + "/internal/inventory", Imports: []string{"github.com/aws/aws-sdk-go-v2/service/ec2"}},
		}
		got := Check(m, pkgs, []Rule{r})
		if len(got) != 4 || strings.Contains(formatViolations(got), m+"/internal/inventory") {
			t.Errorf("violations = %s, want 4 under internal/verify", formatViolations(got))
		}
	})

	pkgs := loadRepoPackages(t)
	if v := Check(m, pkgs, []Rule{r}); len(v) != 0 {
		t.Errorf("violations: %s", formatViolations(v))
	}
	t.Run("deps_negative_controls", func(t *testing.T) {
		graph := map[string][]string{
			m + "/internal/verify":             {m + "/internal/verify/adapters/z3", "net/netip"},
			m + "/internal/verify/adapters/z3": {m + "/internal/validate", "example.com/lib"},
			m + "/internal/validate":           {"net/http"},
			"example.com/lib":                  {"github.com/aws/aws-sdk-go-v2/aws"},
			m + "/internal/verify/smt":         {"example.com/other"},
			"example.com/other":                {"net"},
			"github.com/aws/aws-sdk-go-v2/aws": nil,
			"net/http":                         nil,
			"net":                              nil,
			"net/netip":                        nil,
		}
		roots := []string{m + "/internal/verify", m + "/internal/verify/adapters/z3", m + "/internal/verify/smt"}
		if got := cloudDeps(graph, roots); !slices.Equal(got, []string{"github.com/aws/aws-sdk-go-v2/aws"}) {
			t.Errorf("cloud reached: %q, want the AWS SDK through a third-party module", got)
		}
		if got := networkDeps(m, graph, roots); !slices.Equal(got, []string{"net"}) {
			t.Errorf("network reached outside internal/validate: %q, want net only (net/http is behind validate, net/netip admitted)", got)
		}
	})

	t.Run("deps_repository", func(t *testing.T) {
		graph, roots := depsGraph(t, m)
		if len(roots) < 3 {
			t.Fatalf("roots %q, want the packages of internal/verify", roots)
		}
		if got := cloudDeps(graph, roots); len(got) != 0 {
			t.Errorf("internal/verify reaches cloud SDKs %q", got)
		}
		if got := networkDeps(m, graph, roots); len(got) != 0 {
			t.Errorf("internal/verify reaches %q outside internal/validate", got)
		}
	})

	reached := map[string]bool{}
	for _, p := range Closure(m, pkgs, underRoots(pkgs, []string{"internal/verify"})) {
		reached[p] = true
	}
	for _, p := range pkgs {
		if !reached[p.ImportPath] {
			continue
		}
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, "github.com/aws/") || strings.HasPrefix(imp, "github.com/Azure/") {
				t.Errorf("internal/verify reaches %s, which imports %s", p.ImportPath, imp)
			}
		}
	}
}

// TestVerifyAdapters proves rule verify-adapters (ADR 0017): under
// internal/verify, only internal/verify/adapters/z3 imports internal/validate
// and its subpackages (toolexec among them); packages outside internal/verify
// are not concerned by this rule.
func TestVerifyAdapters(t *testing.T) {
	const m = modulePath
	r := ruleNamed(t, "verify-adapters")
	if r.Kind != Restrict || !slices.Equal(r.From, []string{m + "/internal/verify/..."}) ||
		!slices.Equal(r.Targets, []string{m + "/internal/validate/..."}) || len(r.AllowedTargets) != 0 ||
		!slices.Equal(r.ExceptFrom, []string{m + "/internal/verify/adapters/z3"}) {
		t.Fatalf("rule verify-adapters = %+v", r)
	}

	t.Run("negative_controls", func(t *testing.T) {
		pkgs := []Package{
			{ImportPath: m + "/internal/verify/adapters/z3", Imports: []string{m + "/internal/validate", m + "/internal/validate/toolexec"}},
			{ImportPath: m + "/internal/verify/adapters/z3/sub", Imports: []string{m + "/internal/validate/toolexec"}},
			{ImportPath: m + "/internal/verify/smt", Imports: []string{m + "/internal/validate/toolexec"}},
			{ImportPath: m + "/internal/verify", Imports: []string{m + "/internal/validate"}},
			{ImportPath: m + "/internal/loops/l3", Imports: []string{m + "/internal/validate"}},
		}
		got := Check(m, pkgs, []Rule{r})
		want := []Violation{
			{Rule: "verify-adapters", Importer: m + "/internal/verify", Imported: m + "/internal/validate"},
			{Rule: "verify-adapters", Importer: m + "/internal/verify/adapters/z3/sub", Imported: m + "/internal/validate/toolexec"},
			{Rule: "verify-adapters", Importer: m + "/internal/verify/smt", Imported: m + "/internal/validate/toolexec"},
		}
		if !slices.Equal(got, want) {
			t.Errorf("violations = %s, want %s", formatViolations(got), formatViolations(want))
		}
	})

	t.Run("except_from_is_validated", func(t *testing.T) {
		bad := r
		bad.ExceptFrom = []string{"a/**/b"}
		if got := Check(m, nil, []Rule{bad}); len(got) != 1 || got[0].Importer != "(invalid)" {
			t.Errorf("invalid ExceptFrom pattern: %s, want the rule reported invalid", formatViolations(got))
		}
	})

	pkgs := loadRepoPackages(t)
	if v := Check(m, pkgs, []Rule{r}); len(v) != 0 {
		t.Errorf("violations: %s", formatViolations(v))
	}
}

// depsGraph reads go list -deps -json ./internal/verify/...: every package
// the verifier links, third-party modules and the standard library included.
func depsGraph(t *testing.T, m string) (map[string][]string, []string) {
	t.Helper()
	dir, fsys := repoRoot(t)
	trackSources(t, fsys)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "-json", "./internal/verify/...")
	cmd.Dir = dir
	cmd.Env = goListEnv(os.Environ())
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	graph := map[string][]string{}
	var roots []string
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p struct {
			ImportPath string
			Imports    []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("go list -deps output: %v", err)
		}
		graph[p.ImportPath] = p.Imports
		if p.ImportPath == m+"/internal/verify" || strings.HasPrefix(p.ImportPath, m+"/internal/verify/") {
			roots = append(roots, p.ImportPath)
		}
	}
	return graph, roots
}

// reachFrom returns, sorted, the packages reachable from roots for which bad
// holds, never walking into a package for which skip holds.
func reachFrom(graph map[string][]string, roots []string, skip, bad func(string) bool) []string {
	seen := map[string]bool{}
	stack := slices.Clone(roots)
	var out []string
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[p] || skip(p) {
			continue
		}
		seen[p] = true
		if bad(p) {
			out = append(out, p)
		}
		stack = append(stack, graph[p]...)
	}
	slices.Sort(out)
	return out
}

// cloudDeps: the cloud SDKs reachable from roots, through any package.
func cloudDeps(graph map[string][]string, roots []string) []string {
	return reachFrom(graph, roots, func(string) bool { return false }, func(p string) bool {
		return strings.HasPrefix(p, "github.com/aws/") || strings.HasPrefix(p, "github.com/Azure/")
	})
}

// networkDeps: net and net/http reachable from roots outside the paths
// through internal/validate (ADR 0017 D18); net/netip is pure computation.
func networkDeps(m string, graph map[string][]string, roots []string) []string {
	validate := m + "/internal/validate"
	return reachFrom(graph, roots, func(p string) bool {
		return p == validate || strings.HasPrefix(p, validate+"/")
	}, func(p string) bool {
		return p == "net" || p == "net/http" || strings.HasPrefix(p, "net/http/")
	})
}
