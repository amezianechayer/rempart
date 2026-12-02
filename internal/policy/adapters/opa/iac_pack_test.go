package opa

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	opaast "github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
	"github.com/amezianechayer/rempart/internal/plan"
	"github.com/amezianechayer/rempart/internal/policy"
	policydomain "github.com/amezianechayer/rempart/internal/policy/domain"
	"github.com/amezianechayer/rempart/policies"
)

// iacCatalog is the frozen catalog of the iac pack (decision 3 of the plan of
// M3-T03b), sorted by control_id.
var iacCatalog = []struct {
	id  string
	sev loopsdomain.Severity
	rem policydomain.Remediation
}{
	{"IAC-001", "high", "remove_exposure"},
	{"IAC-002", "high", "enable_encryption"},
	{"IAC-003", "medium", "advisory"},
	{"IAC-004", "medium", "advisory"},
	{"IAC-005", "high", "least_privilege"},
	{"IAC-006", "high", "make_private"},
	{"IAC-007", "high", "least_privilege"},
	{"IAC-008", "low", "advisory"},
	{"IAM-001", "critical", "least_privilege"},
	{"K8S-001", "critical", "make_private"},
	{"K8S-002", "high", "enable_audit_log"},
}

// TestIaCPackMetadataComplete proves ADR 0014 D9: NewIaC compiles the iac
// pack under the barriers of the design pack; each control has a title, a
// control_id of the pattern, unique, a closed severity and remediation; a
// control_id taken from the design pack keeps its severity and remediation;
// the sources are packages rempart.iac.<name>.
func TestIaCPackMetadataComplete(t *testing.T) {
	e, err := NewIaC()
	if err != nil {
		t.Fatalf("NewIaC: %v", err)
	}
	d, err := NewDesign()
	if err != nil {
		t.Fatal(err)
	}
	design := map[string]policydomain.Control{}
	for _, c := range d.Controls() {
		design[c.ID] = c
	}
	controls := e.Controls()
	if len(controls) != len(iacCatalog) {
		t.Fatalf("%d controls, want the %d of the frozen catalog", len(controls), len(iacCatalog))
	}
	for i, c := range controls {
		w := iacCatalog[i]
		if c.ID != w.id || c.Severity != w.sev || c.Remediation != w.rem || c.Title == "" {
			t.Errorf("control %d = (%s, %s, %s, %q), want (%s, %s, %s) with a title", i, c.ID, c.Severity, c.Remediation, c.Title, w.id, w.sev, w.rem)
		}
		if dc, shared := design[c.ID]; shared && (dc.Severity != c.Severity || dc.Remediation != c.Remediation) {
			t.Errorf("%s: severity %s, remediation %s; the design pack has %s, %s (same intent, same severity)", c.ID, c.Severity, c.Remediation, dc.Severity, dc.Remediation)
		}
	}
	if e.Digest() == d.Digest() || len(e.Digest()) != 64 {
		t.Errorf("digest %q: want its own SHA-256", e.Digest())
	}
	pkgLine := regexp.MustCompile(`(?m)^package rempart\.iac\.([a-z_]+)$`)
	err = fs.WalkDir(os.DirFS(repo+"policies"), "iac", func(p string, de fs.DirEntry, err error) error {
		if err != nil || de.IsDir() || strings.HasSuffix(p, "_test.rego") {
			return err
		}
		raw, err := os.ReadFile(repo + "policies/" + p) //nolint:gosec // G304: a file of the pack listed by WalkDir under the repository
		if err != nil {
			return err
		}
		if !pkgLine.Match(raw) {
			t.Errorf("%s: no package rempart.iac.<name>", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestIaCEveryControlHasOkAndKo proves ADR 0014 D9: every control of the iac
// pack has at least one ok and one ko case in the Rego tests, read from their
// syntax tree, in packages rempart.iac_test.*.
func TestIaCEveryControlHasOkAndKo(t *testing.T) {
	e, err := NewIaC()
	if err != nil {
		t.Fatal(err)
	}
	okSet, koSet := map[string]bool{}, map[string]bool{}
	err = fs.WalkDir(policies.IaC, "iac", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.rego") {
			return err
		}
		src, err := fs.ReadFile(policies.IaC, p)
		if err != nil {
			return err
		}
		m, err := opaast.ParseModuleWithOpts(p, string(src), opaast.ParserOptions{RegoVersion: opaast.RegoV1})
		if err != nil {
			return err
		}
		if !strings.HasPrefix(m.Package.Path.String(), "data.rempart.iac_test.") {
			t.Errorf("%s: package %s outside rempart.iac_test", p, m.Package.Path)
		}
		oks, kos := okKoCalls(m)
		for _, id := range oks {
			okSet[id] = true
		}
		for _, id := range kos {
			koSet[id] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range e.Controls() {
		if !okSet[c.ID] || !koSet[c.ID] {
			t.Errorf("%s: ok case %v, ko case %v; want both", c.ID, okSet[c.ID], koSet[c.ID])
		}
	}
}

// TestIaCRegoCasesReplayedByEngine proves obligation (hp) for the iac pack
// (T160, as (gz) for the design pack): every ok and ko case of the Rego tests
// gives the same verdict through EvaluateIaC, and its input is realizable
// (IaCInput.Check: every fact consistent with the extractor of its type), with
// no exception.
func TestIaCRegoCasesReplayedByEngine(t *testing.T) {
	e, err := NewIaC()
	if err != nil {
		t.Fatal(err)
	}
	modules := map[string]*opaast.Module{}
	var tests []opaast.Ref
	err = fs.WalkDir(policies.IaC, "iac", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		src, err := fs.ReadFile(policies.IaC, p)
		if err != nil {
			return err
		}
		m, err := opaast.ParseModuleWithOpts(p, string(src), opaast.ParserOptions{ProcessAnnotation: true, RegoVersion: opaast.RegoV1})
		if err != nil {
			return err
		}
		modules[p] = m
		if strings.HasSuffix(p, "_test.rego") && p != "iac/lib_test.rego" {
			for _, r := range m.Rules {
				if name := r.Head.Name.String(); testRuleRe.MatchString(name) {
					tests = append(tests, m.Package.Path.Append(opaast.StringTerm(name)))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	capture, err := opaast.ParseModuleWithOpts("capture.rego", captureModule, opaast.ParserOptions{RegoVersion: opaast.RegoV1})
	if err != nil {
		t.Fatal(err)
	}
	modules["capture.rego"] = capture
	c := opaast.NewCompiler().WithEnablePrintStatements(true)
	if c.Compile(modules); c.Failed() {
		t.Fatalf("compile the pack, its tests and the capture module: %v", c.Errors)
	}
	kos, oks := 0, 0
	for _, test := range tests {
		name := test.String()
		t.Run(strings.TrimPrefix(name, "data.rempart.iac_test."), func(t *testing.T) {
			sink := &printSink{}
			q := name + " with data.rempart.iac_test.lib.ko as data.rempart.capture.capko" +
				" with data.rempart.iac_test.lib.ok as data.rempart.capture.capok"
			rs, err := rego.New(rego.Compiler(c), rego.Query(q), rego.EnablePrintStatements(true), rego.PrintHook(sink)).Eval(context.Background())
			if err != nil || len(rs) != 1 {
				t.Fatalf("eval %s with the capture: %v, %d results", name, err, len(rs))
			}
			for _, line := range sink.lines {
				var cc capturedCase
				if err := json.Unmarshal([]byte(line), &cc); err != nil {
					t.Fatalf("captured line: %v", err)
				}
				var in policy.IaCInput
				dec := json.NewDecoder(strings.NewReader(string(cc.Input)))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&in); err != nil {
					t.Fatalf("captured input outside IaCInput: %v", err)
				}
				if err := in.Check(); err != nil {
					t.Fatalf("captured input not realizable (obligation (hp)): %v", err)
				}
				fs, err := e.EvaluateIaC(context.Background(), in)
				if err != nil {
					t.Fatalf("EvaluateIaC: %v", err)
				}
				fired := slices.ContainsFunc(fs, func(f loopsdomain.Finding) bool { return f.Code == cc.ID })
				switch {
				case cc.Kind == "ko" && !fired:
					t.Errorf("%s: %s fires under opa test (ko case) and not in the engine", name, cc.ID)
				case cc.Kind == "ok" && fired:
					t.Errorf("%s: %s does not fire under opa test (ok case) and fires in the engine", name, cc.ID)
				}
				if cc.Kind == "ko" {
					kos++
				} else {
					oks++
				}
			}
		})
	}
	if kos < 23 || oks < 14 {
		t.Errorf("%d ko and %d ok cases replayed, want every case of the iac pack", kos, oks)
	}
}

// TestIaCEvaluate proves the output of EvaluateIaC: findings of Source
// policy:iac on addresses of the input; the design entry point refuses
// nothing of the iac pack and the iac entry point is closed to a design
// engine; the probe plan of the offline probe fires its known gaps.
func TestIaCEvaluate(t *testing.T) {
	e, err := NewIaC()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(repo + "internal/plan/testdata/aws-probe.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := plan.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	in, err := policy.NewIaCInput(p, policy.IaCContext{RequiredTags: []string{"owner"}})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := e.EvaluateIaC(context.Background(), in)
	if err != nil {
		t.Fatalf("EvaluateIaC: %v", err)
	}
	got := map[string]bool{}
	for _, f := range fs {
		if f.Source != IaCSource {
			t.Errorf("finding %+v: source %q, want %q", f, f.Source, IaCSource)
		}
		got[f.Code+" "+f.Resource] = true
	}
	for _, want := range []string{"K8S-002 aws_eks_cluster.c", "IAC-004 aws_vpc.v", "IAC-008 aws_vpc.v"} {
		if !got[want] {
			t.Errorf("findings %v: want %s", got, want)
		}
	}
	if got["IAC-003 aws_kms_key.k"] || got["K8S-001 aws_eks_cluster.c"] {
		t.Errorf("findings %v: key rotation and private endpoint of the probe fired", got)
	}
	d, err := NewDesign()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.EvaluateIaC(context.Background(), in); !errors.Is(err, ErrEvaluation) {
		t.Errorf("EvaluateIaC on the design engine = %v, want ErrEvaluation", err)
	}
	if _, err := e.Evaluate(context.Background(), policy.DesignInput{}); err == nil {
		t.Error("Evaluate (design) on the iac engine: want an error")
	}
	bad := in
	bad.Resources = append(slices.Clone(in.Resources), policy.IaCResource{Address: "aws_vpc.x", Type: "aws_vpc", Kind: "vm", Cloud: "aws"})
	if _, err := e.EvaluateIaC(context.Background(), bad); err == nil {
		t.Error("EvaluateIaC on an input whose kind contradicts its type: want an error")
	}
}
