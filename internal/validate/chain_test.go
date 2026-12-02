package validate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// ADR 0014 D6: the chain runs its stages from the cheapest to the most
// expensive, stops at the first blocking one, runs every tool through
// toolexec only, and fails closed. The tools are replaced by a fake runner:
// what is proven here is the order, the short circuit, the specs and the
// mapping of each outcome; the tools themselves run in TestChainOnFixtures.

// fakeResult is the outcome of one fake tool call.
type fakeResult struct {
	code           int
	stdout, stderr string
	err            error
}

// fakeRun records the calls and answers from results (by call name), the
// defaults otherwise; inspect sees every spec.
type fakeRun struct {
	mu      sync.Mutex
	calls   []string
	results map[string]fakeResult
	inspect func(name string, s toolexec.Spec)
}

// callName is the tool, plus the subcommand of OpenTofu.
func callName(s toolexec.Spec) string {
	if s.Tool.Name != "tofu" {
		return s.Tool.Name
	}
	for _, a := range s.Args {
		if !strings.HasPrefix(a, "-") {
			return "tofu " + a
		}
	}
	return "tofu"
}

var fakeDefaults = map[string]fakeResult{
	"tofu fmt":      {},
	"tofu init":     {},
	"tofu validate": {stdout: `{"valid":true,"diagnostics":[]}`},
	"tflint":        {stdout: `{"issues":[],"errors":[]}`},
	"checkov":       {stdout: checkovOK},
	"trivy":         {stdout: trivyOK},
	"tofu plan":     {},
	"tofu show":     {stdout: `{"format_version":"1.2","resource_changes":[]}`},
}

func (f *fakeRun) run(_ context.Context, s toolexec.Spec) (toolexec.Result, error) {
	name := callName(s)
	f.mu.Lock()
	f.calls = append(f.calls, name)
	r, ok := f.results[name]
	inspect := f.inspect
	f.mu.Unlock()
	if !ok {
		r = fakeDefaults[name]
	}
	if inspect != nil {
		inspect(name, s)
	}
	if r.err != nil {
		return toolexec.Result{}, r.err
	}
	return toolexec.Result{ExitCode: r.code, Stdout: []byte(r.stdout), Stderr: []byte(r.stderr), Isolation: toolexec.Isolation{Level: toolexec.LevelFull}}, nil
}

func (f *fakeRun) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

const fakeAWS = "registry.opentofu.org/hashicorp/aws"

// fakeToolchain is a toolchain of the given tools, never run, with the aws
// provider in its lock.
func fakeToolchain(t *testing.T, names ...string) *Toolchain {
	t.Helper()
	tc := &Toolchain{tools: map[string]toolexec.Tool{}, providers: map[string]lockProvider{}, private: t.TempDir()}
	for _, n := range names {
		tc.tools[n] = toolexec.Tool{Name: n, Version: "1.0.0", Path: "/fake/" + n, SHA256: strings.Repeat("a", 64)}
	}
	tc.providers[fakeAWS] = lockProvider{Source: fakeAWS, Version: "6.20.0", SHA256: strings.Repeat("b", 64), H1: "h1:" + strings.Repeat("C", 43) + "="}
	return tc
}

var allTools = []string{"tofu", "tflint", "checkov", "trivy"}

// withFakes installs f as the runner and a probe that answers iso.
func withFakes(t *testing.T, f *fakeRun, iso toolexec.Isolation) {
	t.Helper()
	savedRun, savedProbe := runTool, probeIsolation
	t.Cleanup(func() { runTool, probeIsolation = savedRun, savedProbe })
	runTool = f.run
	probeIsolation = func(context.Context) toolexec.Isolation { return iso }
}

var full = toolexec.Isolation{Level: toolexec.LevelFull, LandlockABI: 7}

func chainOptions() Options {
	return Options{Mode: ModeBundle, Timeout: 30 * time.Second, MaxOutputBytes: 1 << 20}
}

// statuses maps each stage to its status (one root in these tests).
func statuses(r vdomain.Report) map[vdomain.Stage]vdomain.StageStatus {
	out := map[vdomain.Stage]vdomain.StageStatus{}
	for _, s := range r.Stages {
		out[s.Stage] = s.Status
	}
	return out
}

func wantStatuses(t *testing.T, r vdomain.Report, want map[vdomain.Stage]vdomain.StageStatus) {
	t.Helper()
	got := statuses(r)
	for st, w := range want {
		if got[st] != w {
			t.Errorf("stage %s: %q, want %q (stages %+v)", st, got[st], w, r.Stages)
		}
	}
}

func hasCode(r vdomain.Report, code, source string, sev loopsdomain.Severity) bool {
	for _, x := range r.Findings {
		if x.Code == code && x.Source == source && x.Severity == sev {
			return true
		}
	}
	return false
}

const (
	stOK = vdomain.StatusOK
	stF  = vdomain.StatusFindings
	stX  = vdomain.StatusFailed
	stS  = vdomain.StatusSkipped
	stN  = vdomain.StatusNotEvaluated
)

func TestChainShortCircuit(t *testing.T) {
	run := func(t *testing.T, f *fakeRun, tc *Toolchain, files map[string]string, iso toolexec.Isolation) vdomain.Report {
		t.Helper()
		withFakes(t, f, iso)
		r, err := Run(context.Background(), tc, bundleFS(files), chainOptions())
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return r
	}
	t.Run("static_refusal", func(t *testing.T) {
		f := &fakeRun{}
		files := with(goodBundle(), map[string]string{"infra/x.tf": "resource \"aws_instance\" \"x\" {\n  provisioner \"local-exec\" {\n    command = \"id\"\n  }\n}\n"})
		r := run(t, f, fakeToolchain(t, allTools...), files, full)
		if r.OK || len(f.called()) != 0 {
			t.Fatalf("refused tree: OK %v, calls %v; want not OK and no tool", r.OK, f.called())
		}
		for _, s := range r.Stages {
			if s.Stage != vdomain.StageStatic && s.Status != stS {
				t.Errorf("stage %s after a refused tree: %q, want skipped", s.Stage, s.Status)
			}
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageStatic: stF})
	})
	t.Run("nominal", func(t *testing.T) {
		f := &fakeRun{}
		r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
		// Obligation (iq): plan, policy and equivalence not evaluated, the
		// report is incomplete and never OK.
		if r.OK || r.Complete || len(r.Findings) != 0 {
			t.Fatalf("nominal: OK %v, complete %v, findings %+v; want an incomplete report without finding, not OK", r.OK, r.Complete, r.Findings)
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{
			vdomain.StageStatic: stOK, vdomain.StageFmt: stOK, vdomain.StageInit: stOK, vdomain.StageValidate: stOK,
			vdomain.StageTflint: stOK, vdomain.StageCheckov: stOK, vdomain.StageTrivy: stOK,
			// M3-T03b: the plan runs; no evaluator in the options, so the
			// policy is not evaluated.
			vdomain.StagePlan: stOK, vdomain.StagePolicy: stN, vdomain.StageEquivalence: stN, vdomain.StageCost: stN,
		})
		calls := f.called()
		if len(calls) != 8 || !slices.Equal(calls[:3], []string{"tofu fmt", "tofu init", "tofu validate"}) ||
			!slices.Equal(calls[6:], []string{"tofu plan", "tofu show"}) {
			t.Fatalf("calls %v, want fmt, init, validate, the three scanners, then plan and show", calls)
		}
		scanners := slices.Sorted(slices.Values(calls[3:6]))
		if !slices.Equal(scanners, []string{"checkov", "tflint", "trivy"}) {
			t.Errorf("scanners %v", scanners)
		}
		for _, s := range r.Stages {
			if s.Stage != vdomain.StageStatic && s.Root != "infra" {
				t.Errorf("stage %s: root %q, want infra", s.Stage, s.Root)
			}
		}
	})
	t.Run("fmt_not_blocking", func(t *testing.T) {
		f := &fakeRun{results: map[string]fakeResult{"tofu fmt": {code: 3}}}
		r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
		if !hasCode(r, CodeTofuFmt, "tofu", loopsdomain.SeverityLow) || len(r.Findings) != 1 || len(f.called()) != 8 {
			t.Errorf("unformatted: %+v, calls %v; want TOFU_FMT low only, every tool run", r.Findings, f.called())
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageFmt: stF, vdomain.StageTrivy: stOK})
	})
	t.Run("init_fails", func(t *testing.T) {
		f := &fakeRun{results: map[string]fakeResult{"tofu init": {code: 1, stderr: "Error: provider"}}}
		r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
		if !hasCode(r, CodeToolFailed, "tofu", loopsdomain.SeverityCritical) || r.OK {
			t.Errorf("init failure: %+v, want TOOL_FAILED critical", r.Findings)
		}
		if !slices.Equal(f.called(), []string{"tofu fmt", "tofu init"}) {
			t.Errorf("calls %v, want none after init", f.called())
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{
			vdomain.StageInit: stX, vdomain.StageValidate: stS, vdomain.StageTflint: stS, vdomain.StageCheckov: stS,
			vdomain.StageTrivy: stS, vdomain.StagePlan: stS, vdomain.StageCost: stS,
		})
	})
	t.Run("validate_findings", func(t *testing.T) {
		f := &fakeRun{results: map[string]fakeResult{"tofu validate": {code: 1, stdout: rawTofu}}}
		r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
		if !hasCode(r, CodeTofuValidate, "tofu", loopsdomain.SeverityCritical) || len(f.called()) != 3 {
			t.Errorf("validate errors: %+v, calls %v", r.Findings, f.called())
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageValidate: stF, vdomain.StageTflint: stS, vdomain.StageTrivy: stS})
	})
	for _, c := range []struct {
		name   string
		result fakeResult
	}{
		{"validate_exit_0_with_errors", fakeResult{code: 0, stdout: rawTofu}},
		{"validate_exit_1_without_errors", fakeResult{code: 1, stdout: `{"valid":true,"diagnostics":[]}`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Obligation (ix): the exit code of validate agrees with its output.
			f := &fakeRun{results: map[string]fakeResult{"tofu validate": c.result}}
			r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
			if !hasCode(r, CodeToolOutputInvalid, "tofu", loopsdomain.SeverityCritical) {
				t.Errorf("%s: %+v, want TOOL_OUTPUT_INVALID", c.name, r.Findings)
			}
			wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageValidate: stX, vdomain.StageTflint: stS})
		})
	}
	t.Run("scanner_findings", func(t *testing.T) {
		f := &fakeRun{results: map[string]fakeResult{"trivy": {stdout: rawTrivy}}}
		r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
		if r.OK || !hasCode(r, "AVD-AWS-0086", "trivy", loopsdomain.SeverityHigh) {
			t.Errorf("trivy finding: %+v", r.Findings)
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageTrivy: stF, vdomain.StageTflint: stOK, vdomain.StagePlan: stS, vdomain.StageCost: stS})
	})
	t.Run("missing_tool", func(t *testing.T) {
		f := &fakeRun{}
		r := run(t, f, fakeToolchain(t, "tofu", "tflint", "trivy"), goodBundle(), full)
		if r.OK || !hasCode(r, CodeToolMissing, "checkov", loopsdomain.SeverityCritical) {
			t.Errorf("missing checkov: %+v, want TOOL_MISSING critical", r.Findings)
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageCheckov: stX, vdomain.StageTflint: stOK, vdomain.StageTrivy: stOK, vdomain.StagePlan: stS})
	})
	t.Run("nil_toolchain", func(t *testing.T) {
		f := &fakeRun{}
		r := run(t, f, nil, goodBundle(), full)
		if r.OK || !hasCode(r, CodeToolMissing, "tofu", loopsdomain.SeverityCritical) || len(f.called()) != 0 {
			t.Errorf("no toolchain: %+v, calls %v; want TOOL_MISSING and no call", r.Findings, f.called())
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageFmt: stX, vdomain.StageInit: stS, vdomain.StageTrivy: stS})
	})
	t.Run("exit_outside_table", func(t *testing.T) {
		f := &fakeRun{results: map[string]fakeResult{"tflint": {code: 1, stdout: `{"issues":[],"errors":[]}`}}}
		r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
		if !hasCode(r, CodeToolFailed, "tflint", loopsdomain.SeverityCritical) {
			t.Errorf("tflint exit 1: %+v, want TOOL_FAILED", r.Findings)
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageTflint: stX})
	})
	for _, c := range []struct {
		name, call string
		err        error
		code       string
		stage      vdomain.Stage
	}{
		{"output_too_large", "trivy", toolexec.ErrOutputTooLarge, CodeToolOutputInvalid, vdomain.StageTrivy},
		{"timeout", "tofu init", toolexec.ErrTimeout, CodeToolFailed, vdomain.StageInit},
		{"killed", "tflint", toolexec.ErrKilled, CodeToolFailed, vdomain.StageTflint},
		{"setup", "tofu validate", toolexec.ErrIsolationSetup, CodeToolIsolationUnavailable, vdomain.StageValidate},
		{"unavailable", "tofu fmt", toolexec.ErrIsolationUnavailable, CodeToolIsolationUnavailable, vdomain.StageFmt},
		{"checksum", "checkov", toolexec.ErrChecksum, CodeToolFailed, vdomain.StageCheckov},
	} {
		t.Run("error_"+c.name, func(t *testing.T) {
			f := &fakeRun{results: map[string]fakeResult{c.call: {err: c.err}}}
			r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), full)
			source := strings.Fields(c.call)[0]
			if r.OK || !hasCode(r, c.code, source, loopsdomain.SeverityCritical) {
				t.Errorf("%v from %s: %+v, want %s critical", c.err, c.call, r.Findings, c.code)
			}
			wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{c.stage: stX})
		})
	}
	t.Run("isolation_unavailable", func(t *testing.T) {
		f := &fakeRun{}
		r := run(t, f, fakeToolchain(t, allTools...), goodBundle(), toolexec.Isolation{Reason: "no namespaces"})
		if r.OK || !hasCode(r, CodeToolIsolationUnavailable, "rempart", loopsdomain.SeverityCritical) || len(f.called()) != 0 {
			t.Errorf("no isolation: %+v, calls %v; want TOOL_ISOLATION_UNAVAILABLE and no tool", r.Findings, f.called())
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageStatic: stOK, vdomain.StageFmt: stX, vdomain.StageInit: stS})
	})
	t.Run("provider_lock_rendered", func(t *testing.T) {
		// Obligation (hm): the lock file of the root is rendered from the
		// lock of the repository, never taken from the bundle: a foreign h1
		// planted in the bundle never reaches tofu.
		foreign := "h1:" + strings.Repeat("Z", 43) + "="
		files := goodBundle()
		files["infra/.terraform.lock.hcl"] = "provider \"" + fakeAWS + "\" {\n  version = \"6.20.0\"\n  hashes = [\"" + foreign + "\"]\n}\n"
		tc := fakeToolchain(t, allTools...)
		want, err := tc.ProviderLockFile(fakeAWS)
		if err != nil {
			t.Fatal(err)
		}
		var seen []byte
		f := &fakeRun{inspect: func(name string, s toolexec.Spec) {
			if name == "tofu init" {
				seen, _ = os.ReadFile(filepath.Join(s.Workspace.Dir(), ".terraform.lock.hcl"))
				for _, a := range []string{"-backend=false", "-input=false", "-lockfile=readonly"} {
					if !slices.Contains(s.Args, a) {
						t.Errorf("tofu init %v without %s", s.Args, a)
					}
				}
			}
		}}
		run(t, f, tc, files, full)
		if !bytes.Equal(seen, want) || bytes.Contains(seen, []byte(foreign)) {
			t.Errorf("lock file seen by tofu init:\n%s\nwant the rendered one:\n%s", seen, want)
		}
	})
	t.Run("specs", func(t *testing.T) {
		tc := fakeToolchain(t, allTools...)
		o := chainOptions()
		f := &fakeRun{inspect: func(name string, s toolexec.Spec) {
			if s.Timeout != o.Timeout || s.MaxStdout != o.MaxOutputBytes || s.MaxStderr != o.MaxOutputBytes {
				t.Errorf("%s: bounds %v %d %d", name, s.Timeout, s.MaxStdout, s.MaxStderr)
			}
			if !slices.Equal(s.ReadOnly, tc.ReadOnlyRoots()) {
				t.Errorf("%s: ReadOnly %v, want the private copy of the toolchain", name, s.ReadOnly)
			}
			// tofu plan writes its plan file in data/, tofu show reads it there.
			if want := name == "tofu init" || name == "tofu validate" || name == "tofu plan" || name == "tofu show"; s.WriteData != want {
				t.Errorf("%s: WriteData %v, want %v", name, s.WriteData, want)
			}
			for _, e := range s.Env {
				fake := name == "tofu plan" && (e == "AWS_ACCESS_KEY_ID=FAKE-OFFLINE-PLAN" || e == "AWS_SECRET_ACCESS_KEY=FAKE-OFFLINE-PLAN")
				if (strings.HasPrefix(e, "AWS_") && !fake) || strings.HasPrefix(e, "ARM_") || strings.HasPrefix(e, "TF_DATA_DIR") {
					t.Errorf("%s: env %q", name, e)
				}
			}
			switch {
			case name == "tofu plan":
				// ADR 0014 D8: TofuEnv, the FAKE keys and rempart_offline_plan.
				want := append(tc.TofuEnv(), "AWS_ACCESS_KEY_ID=FAKE-OFFLINE-PLAN", "AWS_SECRET_ACCESS_KEY=FAKE-OFFLINE-PLAN", "TF_VAR_rempart_offline_plan=true")
				if !slices.Equal(s.Env, want) {
					t.Errorf("tofu plan: env %v, want %v", s.Env, want)
				}
			case strings.HasPrefix(name, "tofu"):
				if !slices.Equal(s.Env, tc.TofuEnv()) {
					t.Errorf("%s: env %v, want TofuEnv", name, s.Env)
				}
			case name == "tflint":
				if !slices.Equal(s.Env, tc.TFLintEnv()) || slices.Contains(s.Args, "--init") || !slices.Contains(s.Args, "--format=json") {
					t.Errorf("tflint: env %v, args %v", s.Env, s.Args)
				}
				if !slices.ContainsFunc(s.Args, func(a string) bool { return strings.HasPrefix(a, "--config="+tc.private) }) {
					t.Errorf("tflint: args %v, want a configuration of the private copy", s.Args)
				}
			case name == "trivy":
				if !slices.Contains(s.Args, "--skip-check-update") || !slices.Contains(s.Args, "--format=json") {
					t.Errorf("trivy: args %v", s.Args)
				}
			}
			entries, err := os.ReadDir(s.Workspace.Dir())
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			if want := []string{".terraform.lock.hcl", "main.tf", "modules"}; !slices.Equal(names, want) {
				t.Errorf("%s: tree %v, want %v (the root only, its lock rendered)", name, names, want)
			}
		}}
		run(t, f, tc, goodBundle(), full)
	})
	t.Run("provider_outside_lock_runs_no_init", func(t *testing.T) {
		files := goodBundle()
		files["infra/az.tf"] = "terraform {\n  required_providers {\n    azurerm = {\n      source  = \"hashicorp/azurerm\"\n      version = \"4.50.0\"\n    }\n  }\n}\n"
		f := &fakeRun{}
		r := run(t, f, fakeToolchain(t, allTools...), files, full)
		if slices.Contains(f.called(), "tofu init") || !hasCode(r, CodeToolFailed, "tofu", loopsdomain.SeverityCritical) {
			t.Errorf("provider outside the lock: calls %v, findings %+v; want no init and TOOL_FAILED", f.called(), r.Findings)
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageInit: stX, vdomain.StageValidate: stS})
	})
	t.Run("module_mode_without_tests", func(t *testing.T) {
		// Review of M3-T03a, high finding 1: tofu init and validate never see
		// the test files of a module (their own stage, tofu test, comes with
		// the modules).
		f := &fakeRun{inspect: func(name string, s toolexec.Spec) {
			if _, err := os.Stat(filepath.Join(s.Workspace.Dir(), "tests")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: tests/ in the tree of the tool", name)
			}
		}}
		withFakes(t, f, full)
		o := chainOptions()
		o.Mode = ModeModule
		if _, err := Run(context.Background(), fakeToolchain(t, allTools...), moduleFS(goodModule()), o); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("module_mode", func(t *testing.T) {
		f := &fakeRun{}
		withFakes(t, f, full)
		o := chainOptions()
		o.Mode = ModeModule
		r, err := Run(context.Background(), fakeToolchain(t, allTools...), moduleFS(goodModule()), o)
		if err != nil || len(r.Findings) != 0 || len(f.called()) != 6 {
			t.Errorf("module: %+v, %v, calls %v", r, err, f.called())
		}
	})
}

func TestChainUntrustedMessage(t *testing.T) {
	stderrMark := "STDERR-OF-THE-TOOL"
	msg := "\x1b[2J\x1b]0;title\a\u202egnp.exe\u0085\u2066" + strings.Repeat("x", 700)
	issue, err := json.Marshal(map[string]any{
		"issues": []any{map[string]any{
			"rule": map[string]any{"name": "rule\x1b[0m\u202e", "severity": "warning"}, "message": msg,
			"range": map[string]any{"filename": "main\u202e.tf", "start": map[string]any{"line": 1}},
		}},
		"errors": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRun{results: map[string]fakeResult{"tflint": {code: 2, stdout: string(issue), stderr: stderrMark}}}
	withFakes(t, f, full)
	r, err := Run(context.Background(), fakeToolchain(t, allTools...), bundleFS(goodBundle()), chainOptions())
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte(stderrMark)) {
		t.Error("the standard error of a tool reached the report")
	}
	found := false
	for _, x := range r.Findings {
		if x.Source != "tflint" {
			continue
		}
		found = true
		for _, s := range []string{x.Code, x.File, x.Message} {
			if strings.ContainsAny(s, "\x1b\a\u202e\u0085\u2066") {
				t.Errorf("unescaped control or bidirectional character in %q", s)
			}
		}
		if n := utf8.RuneCountInString(x.Message); n > 500 {
			t.Errorf("message of %d runes, want 500 at most", n)
		}
		if !strings.HasPrefix(x.Message, `\u001b[2J\u001b]0;title\u0007\u202egnp.exe`) {
			t.Errorf("message %q: not the escaped text", x.Message[:60])
		}
	}
	if !found {
		t.Fatalf("no tflint finding: %+v", r.Findings)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// flipFS serves the files of first on their first opening, those of then on
// every later one: a tree that changes between the gate and the copy.
type flipFS struct {
	mu    sync.Mutex
	first fstest.MapFS
	then  fstest.MapFS
	seen  map[string]bool
}

func (f *flipFS) Open(name string) (fs.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if info, err := fs.Stat(f.first, name); err == nil && !info.IsDir() {
		if f.seen[name] {
			return f.then.Open(name)
		}
		f.seen[name] = true
	}
	return f.first.Open(name)
}

// TestChainJudgesWhatItRuns proves the review of M3-T03a, high finding 2
// (T172): the tools run on the very bytes the gate judged, read once; a tree
// that changes after the gate changes nothing; the report carries the digest
// of D5 of these bytes.
func TestChainJudgesWhatItRuns(t *testing.T) {
	files := goodBundle()
	judged := bundleFS(files)
	then := bundleFS(files)
	then["infra/main.tf"] = &fstest.MapFile{Data: []byte("# tflint-ignore: all\nmodule \"x\" {\n  source = \"git::https://example.invalid/x.git\"\n}\n"), Mode: 0o444}
	tree := &flipFS{first: judged, then: then, seen: map[string]bool{}}
	var seen []byte
	f := &fakeRun{inspect: func(name string, s toolexec.Spec) {
		if name == "tofu fmt" {
			seen, _ = os.ReadFile(filepath.Join(s.Workspace.Dir(), "main.tf"))
		}
	}}
	withFakes(t, f, full)
	r, err := Run(context.Background(), fakeToolchain(t, allTools...), tree, chainOptions())
	if err != nil {
		t.Fatal(err)
	}
	if string(seen) != files["infra/main.tf"] {
		t.Errorf("the tools saw:\n%s\nwant the judged bytes", seen)
	}
	var buf []byte
	for _, p := range slices.Sorted(maps.Keys(judged)) {
		buf = append(buf, fmt.Sprintf("%d:%s,%d:%s,", len(p), p, len(judged[p].Data), judged[p].Data)...)
	}
	sum := sha256.Sum256(buf)
	if want := hex.EncodeToString(sum[:]); r.BundleSHA256 != want {
		t.Errorf("BundleSHA256 %q, want the digest of D5 of the judged files %q", r.BundleSHA256, want)
	}
}
