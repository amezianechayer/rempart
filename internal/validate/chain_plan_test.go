package validate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
	"github.com/amezianechayer/rempart/internal/policy"
	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// fakePolicy records the input of the iac pack and answers findings or err.
type fakePolicy struct {
	got      *policy.IaCInput
	findings []loopsdomain.Finding
	err      error
}

func (f *fakePolicy) EvaluateIaC(_ context.Context, in policy.IaCInput) ([]loopsdomain.Finding, error) {
	f.got = &in
	return f.findings, f.err
}

func probePlanJSON(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../plan/testdata/aws-probe.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// azurermBundle is goodBundle with an azurerm provider in its root.
func azurermBundle() map[string]string {
	return with(goodBundle(), map[string]string{"infra/azure.tf": `provider "azurerm" {
  features {}
  use_cli = false
  use_msi = false
}
`, "infra/versions.tf": `terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.40.0"
    }
  }
}
`})
}

// TestChainPlanPolicy proves D8 and D9 of ADR 0014 in the chain (step 4 of
// the plan of M3-T03b): after the scanners, tofu plan runs offline (no
// refresh, no lock, the plan file in data/, the FAKE keys and
// rempart_offline_plan, the variables of the options), tofu show gives the
// JSON that plan.Decode reads, and the iac pack judges NewIaCInput of it with
// the context of the options; equivalence stays not evaluated (M3-T07), so
// the report is never complete. A root with azurerm takes the fallback of
// D8: no plan, plan, policy and equivalence not evaluated. Every failure is
// closed and critical.
func TestChainPlanPolicy(t *testing.T) {
	ctxFacts := policy.IaCContext{RequiredTags: []string{"owner"}}
	opts := func(p PolicyEvaluator) Options {
		o := chainOptions()
		o.Policy, o.IaCContext = p, ctxFacts
		o.Variables = map[string]string{"region": "eu-west-3", "rempart_owner": "team-a"}
		return o
	}
	run := func(t *testing.T, f *fakeRun, files map[string]string, o Options) vdomain.Report {
		t.Helper()
		withFakes(t, f, full)
		tc := fakeToolchain(t, allTools...)
		tc.providers["registry.opentofu.org/hashicorp/azurerm"] = lockProvider{Source: "registry.opentofu.org/hashicorp/azurerm", Version: "4.40.0", SHA256: strings.Repeat("d", 64), H1: "h1:" + strings.Repeat("D", 43) + "="}
		r, err := Run(context.Background(), tc, bundleFS(files), o)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return r
	}
	planJSON := probePlanJSON(t)

	t.Run("nominal", func(t *testing.T) {
		// A low finding does not block: equivalence comes next, not evaluated.
		pol := &fakePolicy{findings: []loopsdomain.Finding{{Code: "IAC-008", Source: "policy:iac", Severity: loopsdomain.SeverityLow, Resource: "aws_kms_key.k", Message: "Étiquette"}}}
		var planSpec, showSpec toolexec.Spec
		f := &fakeRun{results: map[string]fakeResult{"tofu show": {stdout: planJSON}}, inspect: func(n string, s toolexec.Spec) {
			switch n {
			case "tofu plan":
				planSpec = s
			case "tofu show":
				showSpec = s
			}
		}}
		r := run(t, f, goodBundle(), opts(pol))
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{
			vdomain.StagePlan: stOK, vdomain.StagePolicy: stF, vdomain.StageEquivalence: stN, vdomain.StageCost: stN,
		})
		if r.Complete || r.OK {
			t.Errorf("report complete %v, ok %v: equivalence is not evaluated, want neither", r.Complete, r.OK)
		}
		if !hasCode(r, "IAC-008", "policy:iac", loopsdomain.SeverityLow) {
			t.Errorf("findings %+v, want the finding of the pack", r.Findings)
		}
		out := "-out=" + filepath.Join(planSpec.Workspace.DataDir(), "plan.bin")
		for _, a := range []string{"plan", "-refresh=false", "-lock=false", "-input=false", "-no-color", out} {
			if !slices.Contains(planSpec.Args, a) {
				t.Errorf("tofu plan args %q, want %s", planSpec.Args, a)
			}
		}
		for _, e := range []string{"AWS_ACCESS_KEY_ID=FAKE-OFFLINE-PLAN", "AWS_SECRET_ACCESS_KEY=FAKE-OFFLINE-PLAN", "TF_VAR_rempart_offline_plan=true", "TF_VAR_region=eu-west-3", "TF_VAR_rempart_owner=team-a"} {
			if !slices.Contains(planSpec.Env, e) {
				t.Errorf("tofu plan env %q, want %s", planSpec.Env, e)
			}
		}
		if !planSpec.WriteData || !slices.Equal(showSpec.Args, []string{"show", "-json", "-no-color", filepath.Join(planSpec.Workspace.DataDir(), "plan.bin")}) {
			t.Errorf("plan writes data %v, show args %q", planSpec.WriteData, showSpec.Args)
		}
		if pol.got == nil || len(pol.got.Resources) != 8 || !slices.Equal(pol.got.Context.RequiredTags, []string{"owner"}) {
			t.Errorf("input of the pack %+v, want the 8 resources of the plan and the context of the options", pol.got)
		}
	})
	t.Run("azurerm_fallback", func(t *testing.T) {
		f := &fakeRun{results: map[string]fakeResult{"tofu show": {stdout: planJSON}}}
		r := run(t, f, azurermBundle(), opts(&fakePolicy{}))
		if slices.Contains(f.called(), "tofu plan") {
			t.Fatalf("calls %q: no plan on a root with azurerm (fallback of D8)", f.called())
		}
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{
			vdomain.StageTrivy: stOK, vdomain.StagePlan: stN, vdomain.StagePolicy: stN, vdomain.StageEquivalence: stN,
		})
	})
	t.Run("blocking_policy", func(t *testing.T) {
		pol := &fakePolicy{findings: []loopsdomain.Finding{{Code: "IAC-003", Source: "policy:iac", Severity: loopsdomain.SeverityMedium, Resource: "aws_kms_key.k", Message: "Clé"}}}
		r := run(t, &fakeRun{results: map[string]fakeResult{"tofu show": {stdout: planJSON}}}, goodBundle(), opts(pol))
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StagePolicy: stF, vdomain.StageEquivalence: stS})
		if r.OK {
			t.Error("a medium finding of the pack: report OK, want refused")
		}
	})
	t.Run("plan_failed", func(t *testing.T) {
		pol := &fakePolicy{}
		r := run(t, &fakeRun{results: map[string]fakeResult{"tofu plan": {code: 1}}}, goodBundle(), opts(pol))
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StagePlan: stX, vdomain.StagePolicy: stS, vdomain.StageEquivalence: stS})
		if !hasCode(r, CodeToolFailed, "tofu", loopsdomain.SeverityCritical) || pol.got != nil {
			t.Errorf("findings %+v, policy called %v; want TOOL_FAILED critical and no policy", r.Findings, pol.got != nil)
		}
	})
	t.Run("show_invalid", func(t *testing.T) {
		r := run(t, &fakeRun{results: map[string]fakeResult{"tofu show": {stdout: `{"format_version":"9.9","resource_changes":[]}`}}}, goodBundle(), opts(&fakePolicy{}))
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StagePlan: stX, vdomain.StagePolicy: stS})
		if !hasCode(r, CodeToolOutputInvalid, "tofu", loopsdomain.SeverityCritical) {
			t.Errorf("findings %+v, want TOOL_OUTPUT_INVALID critical", r.Findings)
		}
	})
	t.Run("no_evaluator", func(t *testing.T) {
		r := run(t, &fakeRun{results: map[string]fakeResult{"tofu show": {stdout: planJSON}}}, goodBundle(), opts(nil))
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StagePlan: stOK, vdomain.StagePolicy: stN})
	})
	t.Run("evaluator_error", func(t *testing.T) {
		r := run(t, &fakeRun{results: map[string]fakeResult{"tofu show": {stdout: planJSON}}}, goodBundle(), opts(&fakePolicy{err: errors.New("boom")}))
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StagePlan: stOK, vdomain.StagePolicy: stX})
		if !hasCode(r, CodePolicyFailed, "policy:iac", loopsdomain.SeverityCritical) {
			t.Errorf("findings %+v, want POLICY_FAILED critical", r.Findings)
		}
	})
	t.Run("input_refused", func(t *testing.T) {
		unknownType := strings.ReplaceAll(planJSON, `"type": "aws_kms_key"`, `"type": "aws_mystery"`)
		unknownType = strings.ReplaceAll(unknownType, `"address": "aws_kms_key.k"`, `"address": "aws_mystery.k"`)
		r := run(t, &fakeRun{results: map[string]fakeResult{"tofu show": {stdout: unknownType}}}, goodBundle(), opts(&fakePolicy{}))
		wantStatuses(t, r, map[vdomain.Stage]vdomain.StageStatus{vdomain.StagePlan: stOK, vdomain.StagePolicy: stX})
		if !hasCode(r, CodePolicyInputInvalid, "policy:iac", loopsdomain.SeverityCritical) {
			t.Errorf("findings %+v, want POLICY_INPUT_INVALID critical", r.Findings)
		}
	})
	t.Run("variable_refused", func(t *testing.T) {
		withFakes(t, &fakeRun{}, full)
		for _, vars := range []map[string]string{{"Bad-Name": "x"}, {"region": "eu-west-3\nTF_LOG=TRACE"}, {"region": strings.Repeat("a", 300)}} {
			o := opts(nil)
			o.Variables = vars
			if _, err := Run(context.Background(), fakeToolchain(t, allTools...), bundleFS(goodBundle()), o); err == nil {
				t.Errorf("Run with variables %q: want an error of options", vars)
			}
		}
	})
}
