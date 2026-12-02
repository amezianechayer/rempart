package validate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// runTool is the only runner of the chain (ADR 0014 D6, rule exec-confined):
// toolexec.Run; a test of this package replaces it to prove the order and the
// short circuit without running the tools.
var runTool = toolexec.Run

// probeIsolation is the isolation probe of ADR 0015; a test of this package
// replaces it.
var probeIsolation = toolexec.Probe

// Options bound one run of the chain.
type Options struct {
	Mode           Mode
	Timeout        time.Duration // per tool run
	MaxOutputBytes int64         // per output stream of a tool
	// Policy evaluates the iac pack (opa.Engine.EvaluateIaC), injected by the
	// caller (rule adapters-edge); nil leaves the policy stage not evaluated.
	Policy PolicyEvaluator
	// IaCContext are the facts of the graph for the iac pack.
	IaCContext policy.IaCContext
	// Variables are the values of the variables of the roots, passed to the
	// plan as TF_VAR_<name> (ADR 0014 D8: never a .tfvars of the tree).
	Variables map[string]string
	// Isolation is the execution port of the isolation probe of the chain,
	// nil for the real probe. An injected probe can only refuse: toolexec
	// probes again before every tool (ADR 0015 D1, verification 12).
	Isolation func(context.Context) toolexec.Isolation
}

// PolicyEvaluator evaluates the iac pack on the facts of a plan.
type PolicyEvaluator interface {
	EvaluateIaC(ctx context.Context, in policy.IaCInput) ([]loopsdomain.Finding, error)
}

// Codes of the policy stage.
const (
	CodePolicyInputInvalid = "POLICY_INPUT_INVALID"
	CodePolicyFailed       = "POLICY_FAILED"
)

var (
	variableNameRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	variableValueRe = regexp.MustCompile(`^[A-Za-z0-9_.:/@+=,-]{0,256}$`)
	// fallbackSources are the providers that cannot plan offline (section
	// "Résultat de la sonde" of ADR 0014, TestOfflinePlanProbe): a root that
	// requires one takes the fallback of D8.
	fallbackSources = []string{"registry.opentofu.org/hashicorp/azurerm"}
)

// checkVariables refuses a variable outside the grammar, or the reserved
// rempart_offline_plan, set by the chain alone.
func checkVariables(vars map[string]string) bool {
	for k, v := range vars {
		if !variableNameRe.MatchString(k) || !variableValueRe.MatchString(v) || k == "rempart_offline_plan" {
			return false
		}
	}
	return true
}

// toolStages and portStages are the stages after the gate, in the order of
// D6; the port stages (plan, policy, equivalence, cost) are not evaluated
// until their ports exist (M3-T03b).
var (
	toolStages = []vdomain.Stage{
		vdomain.StageFmt, vdomain.StageInit, vdomain.StageValidate,
		vdomain.StageTflint, vdomain.StageCheckov, vdomain.StageTrivy,
	}
	portStages = []vdomain.Stage{vdomain.StagePlan, vdomain.StagePolicy, vdomain.StageEquivalence, vdomain.StageCost}
)

// registry is the registry of the providers of the lock.
const registry = "registry.opentofu.org/"

// Run is the chain of D6 on the tree bundle: the static gate first (no tool
// on a refused tree), then, root by root, fmt, init on the private mirror
// with the lock file rendered from the lock of the repository (obligation
// (hm)), validate, then tflint, Checkov and Trivy in parallel, every tool
// through toolexec under the full isolation of ADR 0015; it stops at the
// first blocking stage (a finding of medium or more, or a failure), the
// following ones skipped. It fails closed: a missing tool, a failed run, an
// exit code outside the table of the tool, an unreadable output or an
// unavailable isolation is a critical finding. A nil toolchain is a toolchain
// without any tool. An error is returned for a cancelled context or a broken
// workspace only.
func Run(ctx context.Context, tc *Toolchain, bundle fs.FS, o Options) (vdomain.Report, error) {
	if (o.Mode != ModeBundle && o.Mode != ModeModule) || o.Timeout <= 0 || o.MaxOutputBytes <= 0 || !checkVariables(o.Variables) {
		return vdomain.Report{}, errors.New("validate: invalid chain options")
	}
	snap, static := Judge(bundle, o.Mode)
	roots := chainRoots(snap, o.Mode)
	stages := []vdomain.StageResult{{Stage: vdomain.StageStatic, Status: statusOf(static, false)}}
	all := slices.Clone(static)
	var isoInfo *vdomain.IsolationInfo
	finish := func() vdomain.Report {
		r := withStages(all, stages)
		r.Isolation = isoInfo
		r.BundleSHA256 = snap.Digest()
		r.Toolchain = tc.Info() // obligations (ir), (jb)
		return r
	}
	if len(static) > 0 {
		for _, r := range roots {
			stages = append(stages, skipped(r, o.Mode, append(slices.Clone(toolStages), portStages...))...)
		}
		return finish(), nil
	}
	probe := probeIsolation
	if o.Isolation != nil {
		probe = o.Isolation
	}
	iso := probe(ctx)
	isoInfo = &vdomain.IsolationInfo{Level: string(iso.Level), LandlockABI: iso.LandlockABI}
	blocked := false
	for _, root := range roots {
		if blocked {
			stages = append(stages, skipped(root, o.Mode, append(slices.Clone(toolStages), portStages...))...)
			continue
		}
		rs, f, b, err := runRoot(ctx, tc, snap, root, iso, o)
		if err != nil {
			return vdomain.Report{}, err
		}
		stages, all, blocked = append(stages, rs...), append(all, f...), b
	}
	return finish(), nil
}

// StaticReport is the report of the static gate alone (rempart check
// --static): complete for its scope, the gate.
func StaticReport(static []loopsdomain.Finding) vdomain.Report {
	return withStages(static, []vdomain.StageResult{{Stage: vdomain.StageStatic, Status: statusOf(static, false)}})
}

// requiredStages are the stages without which a report is never complete
// (obligation (iq), T174): the cost stays not evaluated in M3 (Q6).
var requiredStages = []vdomain.Stage{vdomain.StagePlan, vdomain.StagePolicy, vdomain.StageEquivalence}

func withStages(all []loopsdomain.Finding, stages []vdomain.StageResult) vdomain.Report {
	r := newReport(all)
	r.Stages = stages
	r.Complete = !slices.ContainsFunc(stages, func(s vdomain.StageResult) bool {
		return s.Status == vdomain.StatusNotEvaluated && slices.Contains(requiredStages, s.Stage)
	})
	r.OK = r.OK && r.Complete
	return r
}

// chainRoots are the roots of the snapshot: the roots of a bundle present,
// in their order, or the module itself.
func chainRoots(snap Snapshot, m Mode) []string {
	if m == ModeModule {
		return []string{"."}
	}
	var out []string
	for _, r := range bundleRoots {
		if slices.ContainsFunc(snap.entries, func(e entry) bool { return strings.HasPrefix(e.path, r+"/") }) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return []string{bundleRoots[0]}
	}
	return out
}

// rootLabel is the root of a stage result: the root of a bundle, none for a
// module.
func rootLabel(root string, m Mode) string {
	if m == ModeModule {
		return ""
	}
	return root
}

func skipped(root string, m Mode, stages []vdomain.Stage) []vdomain.StageResult {
	out := make([]vdomain.StageResult, 0, len(stages))
	for _, s := range stages {
		out = append(out, vdomain.StageResult{Stage: s, Status: vdomain.StatusSkipped, Root: rootLabel(root, m)})
	}
	return out
}

// statusOf is the status of a stage with findings f.
func statusOf(f []loopsdomain.Finding, failed bool) vdomain.StageStatus {
	switch {
	case failed:
		return vdomain.StatusFailed
	case len(f) > 0:
		return vdomain.StatusFindings
	}
	return vdomain.StatusOK
}

// blocking reports whether a stage stops the chain.
func blocking(f []loopsdomain.Finding, failed bool) bool {
	if failed {
		return true
	}
	for _, x := range f {
		if x.Severity.Weight() >= loopsdomain.SeverityMedium.Weight() {
			return true
		}
	}
	return false
}

// toolFinding builds a critical finding of Rempart about a tool, with a fixed
// message: never an output of the tool.
func toolFinding(code, source, message string) loopsdomain.Finding {
	return finding(code, source, loopsdomain.SeverityCritical, "", "", 0, message)
}

// stageOutcome is the outcome of one stage of one root.
type stageOutcome struct {
	findings []loopsdomain.Finding
	failed   bool
	code     int    // exit code of the tool, when it ran
	stdout   []byte // output of the tool, when it ran
}

// rootRun is the run of the tools on one root.
type rootRun struct {
	ctx  context.Context
	tc   *Toolchain
	ws   *toolexec.Workspace
	o    Options
	root string
}

func runRoot(ctx context.Context, tc *Toolchain, snap Snapshot, root string, iso toolexec.Isolation, o Options) ([]vdomain.StageResult, []loopsdomain.Finding, bool, error) {
	label := rootLabel(root, o.Mode)
	var stages []vdomain.StageResult
	var all []loopsdomain.Finding
	result := func(s vdomain.Stage, out stageOutcome, tool string) bool {
		r := vdomain.StageResult{Stage: s, Status: statusOf(out.findings, out.failed), Root: label}
		if t, ok := tc.tool(tool); ok {
			r.Tool, r.Version = t.Name, t.Version
		}
		stages = append(stages, r)
		all = append(all, out.findings...)
		return blocking(out.findings, out.failed)
	}
	rest := func(from vdomain.Stage) {
		i := slices.Index(toolStages, from)
		stages = append(stages, skipped(root, o.Mode, append(slices.Clone(toolStages[i:]), portStages...))...)
	}
	if iso.Level != toolexec.LevelFull {
		result(vdomain.StageFmt, stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolIsolationUnavailable, "rempart", "full tool isolation unavailable (ADR 0015)")}, failed: true}, "tofu")
		rest(vdomain.StageInit)
		return stages, all, true, nil
	}
	ws, err := toolexec.NewWorkspace()
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = ws.Close() }()
	lockErr, sources, err := fillWorkspace(ws, snap, root, tc)
	if err != nil {
		return nil, nil, false, err
	}
	rr := rootRun{ctx: ctx, tc: tc, ws: ws, o: o, root: label}

	if result(vdomain.StageFmt, rr.fmt(), "tofu") {
		rest(vdomain.StageInit)
		return stages, all, true, ctx.Err()
	}
	// No tool on a root whose providers are outside the lock.
	init := stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolFailed, "tofu", "provider outside the lock of the repository")}, failed: true}
	if !lockErr {
		init = rr.run("tofu", []string{"init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"}, tc.tofuEnv(), true, []int{0}, "")
	}
	if result(vdomain.StageInit, init, "tofu") {
		rest(vdomain.StageValidate)
		return stages, all, true, ctx.Err()
	}
	if result(vdomain.StageValidate, rr.validate(), "tofu") {
		rest(vdomain.StageTflint)
		return stages, all, true, ctx.Err()
	}
	var scanners [3]stageOutcome
	var wg sync.WaitGroup
	for i, f := range []func() stageOutcome{
		func() stageOutcome {
			return rr.run("tflint", []string{"--format=json", "--no-color", "--config=" + tc.tflintConfigPath()}, tc.tflintEnv(), false, []int{0, 2}, "tflint")
		},
		func() stageOutcome {
			return rr.checkov()
		},
		func() stageOutcome {
			return rr.run("trivy", []string{"config", "--format=json", "--quiet", "--skip-check-update", "--disable-telemetry", "."}, nil, false, []int{0}, "trivy")
		},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			scanners[i] = f()
		}()
	}
	wg.Wait()
	b := false
	for i, s := range []vdomain.Stage{vdomain.StageTflint, vdomain.StageCheckov, vdomain.StageTrivy} {
		b = result(s, scanners[i], []string{"tflint", "checkov", "trivy"}[i]) || b
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}
	if b {
		stages = append(stages, skipped(root, o.Mode, portStages)...)
		return stages, all, true, nil
	}
	notEvaluated := func(from vdomain.Stage) {
		for _, s := range portStages[slices.Index(portStages, from):] {
			stages = append(stages, vdomain.StageResult{Stage: s, Status: vdomain.StatusNotEvaluated, Root: label})
		}
	}
	// Fallback of D8: a provider that cannot plan offline. A module alone has
	// no provider configuration to plan with: its stage is tofu test (T04).
	if o.Mode == ModeModule || slices.ContainsFunc(sources, func(s string) bool { return slices.Contains(fallbackSources, s) }) {
		notEvaluated(vdomain.StagePlan)
		return stages, all, false, ctx.Err()
	}
	planned, out := rr.plan()
	if result(vdomain.StagePlan, out, "tofu") {
		stages = append(stages, skipped(root, o.Mode, portStages[1:])...)
		return stages, all, true, ctx.Err()
	}
	if o.Policy == nil {
		notEvaluated(vdomain.StagePolicy)
		return stages, all, false, ctx.Err()
	}
	if result(vdomain.StagePolicy, rr.policy(planned), "") {
		stages = append(stages, skipped(root, o.Mode, portStages[2:])...)
		return stages, all, true, ctx.Err()
	}
	notEvaluated(vdomain.StageEquivalence)
	return stages, all, false, ctx.Err()
}

// plan runs tofu plan offline (ADR 0014 D8: no refresh, no lock, the plan
// file in data/, the FAKE keys, rempart_offline_plan and the variables of the
// options), then tofu show -json, read by plan.Decode.
func (rr rootRun) plan() (plan.Plan, stageOutcome) {
	file := filepath.Join(rr.ws.DataDir(), "plan.bin")
	env := append(rr.tc.tofuEnv(), "AWS_ACCESS_KEY_ID=FAKE-OFFLINE-PLAN", "AWS_SECRET_ACCESS_KEY=FAKE-OFFLINE-PLAN", "TF_VAR_rempart_offline_plan=true")
	names := make([]string, 0, len(rr.o.Variables))
	for k := range rr.o.Variables {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		env = append(env, "TF_VAR_"+k+"="+rr.o.Variables[k])
	}
	out := rr.run("tofu", []string{"plan", "-refresh=false", "-lock=false", "-input=false", "-no-color", "-out=" + file}, env, true, []int{0}, "")
	if out.failed {
		return plan.Plan{}, out
	}
	shown := rr.run("tofu", []string{"show", "-json", "-no-color", file}, rr.tc.tofuEnv(), true, []int{0}, "")
	if shown.failed {
		return plan.Plan{}, shown
	}
	p, err := plan.Decode(shown.stdout)
	if err != nil {
		return plan.Plan{}, stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolOutputInvalid, "tofu", "plan outside its closed form")}, failed: true}
	}
	return p, stageOutcome{code: shown.code}
}

// policy judges the facts of the plan by the iac pack (ADR 0014 D9).
func (rr rootRun) policy(p plan.Plan) stageOutcome {
	in, err := policy.NewIaCInput(p, rr.o.IaCContext)
	if err != nil {
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodePolicyInputInvalid, "policy:iac", "plan without facts for the iac pack")}, failed: true}
	}
	fs, err := rr.o.Policy.EvaluateIaC(rr.ctx, in)
	if err != nil {
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodePolicyFailed, "policy:iac", "evaluation of the iac pack failed")}, failed: true}
	}
	return stageOutcome{findings: fs}
}

// fillWorkspace writes the files of the root from the snapshot of the gate,
// never from the tree again (T172): every file but the lock file of the root,
// which is rendered from the lock of the repository for the providers the
// root requires (obligation (hm)), and but the test files of a module, whose
// stage (tofu test) comes with the modules (T171). lockErr when a required
// provider is outside the lock.
func fillWorkspace(ws *toolexec.Workspace, snap Snapshot, root string, tc *Toolchain) (lockErr bool, sources []string, err error) {
	for _, e := range snap.entries {
		rel := e.path
		if root != "." {
			var ok bool
			if rel, ok = strings.CutPrefix(e.path, root+"/"); !ok {
				continue
			}
		}
		if e.kind == kindLock || e.kind == kindModuleTst || e.kind == kindManifest {
			continue
		}
		if e.kind == kindRootTF || e.kind == kindModuleTF {
			sources = append(sources, requiredSources(e.path, e.data)...)
		}
		if err := ws.WriteFile(rel, e.data); err != nil {
			return false, nil, fmt.Errorf("validate: workspace: %w", err)
		}
	}
	slices.Sort(sources)
	sources = slices.Compact(sources)
	if len(sources) == 0 || tc == nil {
		return false, sources, nil
	}
	lock, lerr := tc.ProviderLockFile(sources...)
	if lerr != nil {
		return true, sources, nil //nolint:nilerr // a provider outside the lock is a finding of the init stage, not a fault of the chain
	}
	if err := ws.WriteFile(".terraform.lock.hcl", lock); err != nil {
		return false, nil, fmt.Errorf("validate: workspace: %w", err)
	}
	return false, sources, nil
}

// requiredSources returns the registry sources of the required_providers of
// a file the gate admitted.
func requiredSources(name string, data []byte) []string {
	f, diags := hclsyntax.ParseConfig(data, name, hcl.InitialPos)
	body, ok := f.Body.(*hclsyntax.Body)
	if diags.HasErrors() || !ok {
		return nil
	}
	var out []string
	for _, b := range body.Blocks {
		if b.Type != "terraform" {
			continue
		}
		for _, rp := range b.Body.Blocks {
			if rp.Type != "required_providers" {
				continue
			}
			for _, a := range rp.Body.Attributes {
				v, d := a.Expr.Value(nil)
				if d.HasErrors() || !v.Type().IsObjectType() || !v.Type().HasAttribute("source") {
					continue
				}
				if src := v.GetAttr("source"); src.IsKnown() && !src.IsNull() && src.Type().FriendlyName() == "string" {
					out = append(out, registry+src.AsString())
				}
			}
		}
	}
	return out
}

// run runs tool with args on the root and turns its outcome into findings:
// an exit code outside okCodes, a failed run, an unreadable output are
// critical findings; source names the parser of its standard output (none
// for init and fmt). Its standard error is never read.
func (rr rootRun) run(tool string, args, env []string, writeData bool, okCodes []int, source string) stageOutcome {
	t, ok := rr.tc.tool(tool)
	if !ok {
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolMissing, tool, "tool missing from the toolchain")}, failed: true}
	}
	res, err := runTool(rr.ctx, toolexec.Spec{
		Tool: t, Args: args, Workspace: rr.ws, Env: env, WriteData: writeData, ReadOnly: rr.tc.ReadOnlyRoots(),
		Timeout: rr.o.Timeout, MaxStdout: rr.o.MaxOutputBytes, MaxStderr: rr.o.MaxOutputBytes,
	})
	switch {
	case errors.Is(err, toolexec.ErrIsolationUnavailable), errors.Is(err, toolexec.ErrIsolationSetup):
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolIsolationUnavailable, tool, "tool isolation failed")}, failed: true}
	case errors.Is(err, toolexec.ErrOutputTooLarge):
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolOutputInvalid, tool, "output over its bound")}, failed: true}
	case err != nil:
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolFailed, tool, "run failed")}, failed: true}
	case !slices.Contains(okCodes, res.ExitCode):
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolFailed, tool, "exit code outside the table of the tool")}, failed: true}
	case source == "":
		return stageOutcome{code: res.ExitCode, stdout: res.Stdout}
	}
	f, perr := parseRaw(source, res.Stdout)
	if perr != nil {
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolOutputInvalid, tool, "unreadable output of "+tool)}, failed: true}
	}
	for i := range f {
		if rr.root != "" && f[i].File != "" {
			f[i].File = untrusted(rr.root + "/" + strings.TrimPrefix(f[i].File, "/"))
		}
	}
	return stageOutcome{findings: f, code: res.ExitCode, stdout: res.Stdout}
}

// checkovLaunchArgs is the constant literal of D6 of ADR 0016: the interpreter
// isolated (-I), no bytecode written (-B), Terraform only, nothing
// downloaded. No configuration file, external check, API key or soft fail.
var checkovLaunchArgs = []string{
	"-I", "-B", "-m", "checkov.main", "-d", ".", "-o", "json", "--quiet",
	"--framework", "terraform", "--skip-download", "--download-external-modules", "false",
}

// checkov runs Checkov (D7 of ADR 0016): exit 0 with a single report and no
// failed check, exit 1 with failed checks; any other agreement fails closed.
func (rr rootRun) checkov() stageOutcome {
	out := rr.run("checkov", checkovLaunchArgs, nil, false, []int{0, 1}, "checkov")
	if out.failed {
		return out
	}
	single := bytes.HasPrefix(bytes.TrimLeft(out.stdout, " \t\r\n"), []byte("{"))
	// summary.failed is the number of failed checks (review of M3-T03c).
	var report struct {
		Results struct {
			FailedChecks []json.RawMessage `json:"failed_checks"`
		} `json:"results"`
		Summary struct {
			Failed *int `json:"failed"`
		} `json:"summary"`
	}
	counted := single && json.Unmarshal(out.stdout, &report) == nil && report.Summary.Failed != nil &&
		*report.Summary.Failed == len(report.Results.FailedChecks)
	if !counted || (len(out.findings) > 0) != (out.code == 1) {
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolOutputInvalid, "checkov", "exit code of checkov against its output")}, failed: true}
	}
	return out
}

// validate runs tofu validate -json: its exit code agrees with its output, 1
// with an error diagnostic, 0 without (obligation (ix)).
func (rr rootRun) validate() stageOutcome {
	out := rr.run("tofu", []string{"validate", "-json", "-no-color"}, rr.tc.tofuEnv(), true, []int{0, 1}, "tofu")
	if out.failed {
		return out
	}
	hasError := slices.ContainsFunc(out.findings, func(f loopsdomain.Finding) bool { return f.Code == CodeTofuValidate })
	if hasError != (out.code == 1) {
		return stageOutcome{findings: []loopsdomain.Finding{toolFinding(CodeToolOutputInvalid, "tofu", "exit code of validate against its output")}, failed: true}
	}
	return out
}

// fmt runs tofu fmt -check: 0 formatted, 3 unformatted (TOFU_FMT, low, not
// blocking), anything else a failure.
func (rr rootRun) fmt() stageOutcome {
	out := rr.run("tofu", []string{"fmt", "-check", "-recursive", "-list=false", "-no-color"}, rr.tc.tofuEnv(), false, []int{0, 3}, "")
	if !out.failed && out.code == 3 {
		out.findings = []loopsdomain.Finding{finding(CodeTofuFmt, "tofu", loopsdomain.SeverityLow, "", "", 0, "files not formatted (tofu fmt)")}
	}
	return out
}
