package validate

import (
	"context"
	"slices"
	"strings"
	"testing"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// checkovArgs is the literal of D6 of ADR 0016.
var checkovArgs = []string{
	"-I", "-B", "-m", "checkov.main", "-d", ".", "-o", "json", "--quiet",
	"--framework", "terraform", "--skip-download", "--download-external-modules", "false",
}

// TestCheckovExitCodes proves D7 of ADR 0016 with obligation (ip): exit 0
// with a single report and no failed check, exit 1 with failed checks; any
// disagreement between the code and the output is TOOL_OUTPUT_INVALID, any
// other code TOOL_FAILED, both critical. Checkov runs with the arguments of
// D6 and nothing else.
func TestCheckovExitCodes(t *testing.T) {
	cases := map[string]struct {
		res        fakeResult
		status     vdomain.StageStatus
		code       string
		wantFinder bool
	}{
		"clean":              {res: fakeResult{code: 0, stdout: checkovOK}, status: stOK},
		"failed_checks":      {res: fakeResult{code: 1, stdout: rawCheckov}, status: stF, code: "CKV_AWS_18"},
		"zero_with_failures": {res: fakeResult{code: 0, stdout: rawCheckov}, status: stX, code: CodeToolOutputInvalid},
		"one_without":        {res: fakeResult{code: 1, stdout: checkovOK}, status: stX, code: CodeToolOutputInvalid},
		"other_code":         {res: fakeResult{code: 2, stdout: checkovOK}, status: stX, code: CodeToolFailed},
		"signal":             {res: fakeResult{code: -1}, status: stX, code: CodeToolFailed},
		"array":              {res: fakeResult{code: 0, stdout: "[" + checkovOK + "]"}, status: stX, code: CodeToolOutputInvalid},
		"parsing_errors": {
			res:    fakeResult{code: 1, stdout: `{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_X"}],"parsing_errors":["main.tf"]},"summary":{"parsing_errors":1,"resource_count":2}}`},
			status: stX, code: CodeToolOutputInvalid,
		},
		"no_resource": {
			res:    fakeResult{code: 0, stdout: `{"check_type":"terraform","results":{"failed_checks":[],"parsing_errors":[]},"summary":{"parsing_errors":0,"resource_count":0}}`},
			status: stX, code: CodeToolOutputInvalid,
		},
		"empty": {res: fakeResult{code: 0}, status: stX, code: CodeToolOutputInvalid},
		// Review of M3-T03c: summary.failed is the number of failed checks.
		"summary_failed_mismatch": {
			res:    fakeResult{code: 0, stdout: `{"check_type":"terraform","results":{"failed_checks":[],"parsing_errors":[]},"summary":{"failed":2,"parsing_errors":0,"resource_count":2}}`},
			status: stX, code: CodeToolOutputInvalid,
		},
		"summary_failed_missing": {
			res:    fakeResult{code: 0, stdout: `{"check_type":"terraform","results":{"failed_checks":[],"parsing_errors":[]},"summary":{"parsing_errors":0,"resource_count":2}}`},
			status: stX, code: CodeToolOutputInvalid,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var args []string
			f := &fakeRun{results: map[string]fakeResult{"checkov": c.res}, inspect: func(n string, s toolexec.Spec) {
				if n == "checkov" {
					args = slices.Clone(s.Args)
				}
			}}
			withFakes(t, f, full)
			r, err := Run(context.Background(), fakeToolchain(t, allTools...), bundleFS(goodBundle()), chainOptions())
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if !slices.Equal(args, checkovArgs) {
				t.Errorf("checkov args %q, want %q", args, checkovArgs)
			}
			wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StageCheckov: c.status})
			if c.code == "" {
				return
			}
			sev := loopsdomain.SeverityCritical
			if c.status == stF {
				sev = loopsdomain.SeverityMedium
			}
			if !hasCode(r, c.code, "checkov", sev) {
				t.Errorf("findings %+v, want %s from checkov, %s", r.Findings, c.code, sev)
			}
		})
	}
}

// TestCheckovConfigNeverInTree proves the mitigation of the implicit
// configuration of Checkov (review of M3-T03c): a .checkov.yaml or
// .checkov.yml of a bundle, which could skip checks or soft fail, is refused
// by the static gate and never reaches the tree of the tool.
func TestCheckovConfigNeverInTree(t *testing.T) {
	for _, name := range []string{"infra/.checkov.yaml", "infra/.checkov.yml", ".checkov.yaml"} {
		_, findings := Judge(bundleFS(with(goodBundle(), map[string]string{name: "soft-fail: true\n"})), ModeBundle)
		if len(find(findings, CodeStaticFile)) == 0 {
			t.Errorf("%s: findings %+v, want STATIC_FILE", name, findings)
		}
	}
}

// TestReportToolchain proves obligations (ir) and (jb): a report of the chain
// names its toolchain (sum of the lock, minor and sum of the interpreter of
// Checkov); a run without toolchain names none.
func TestReportToolchain(t *testing.T) {
	withFakes(t, &fakeRun{}, full)
	tc := fakeToolchain(t, allTools...)
	tc.lockSHA256, tc.pythonMinor = strings.Repeat("c", 64), "3.12"
	r, err := Run(context.Background(), tc, bundleFS(goodBundle()), chainOptions())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := vdomain.ToolchainInfo{LockSHA256: strings.Repeat("c", 64), PythonMinor: "3.12", PythonSHA256: strings.Repeat("a", 64)}
	if r.Toolchain == nil || *r.Toolchain != want {
		t.Errorf("Toolchain = %+v, want %+v", r.Toolchain, want)
	}
	r, err = Run(context.Background(), nil, bundleFS(goodBundle()), chainOptions())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if r.Toolchain != nil {
		t.Errorf("Toolchain = %+v without a toolchain, want nil", r.Toolchain)
	}
}
