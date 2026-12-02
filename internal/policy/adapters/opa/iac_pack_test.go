package opa

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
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

// planOf builds a synthetic plan whose extraction gives the facts of in
// (obligation (hp), review of M3-T03b): each fact of a resource becomes the
// attribute its extractor reads; the references are the refs of the input.
func planOf(t *testing.T, in policy.IaCInput) plan.Plan {
	t.Helper()
	p := plan.Plan{FormatVersion: "1.2"}
	doc := func(anyAction, anyResource bool) string {
		action, resource := `"s3:GetObject"`, `"arn:aws:s3:::b/*"`
		if anyAction {
			action = `"*"`
		}
		if anyResource {
			resource = `"*"`
		}
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":` + action + `,"Resource":` + resource + `}]}`
	}
	val := func(b *bool) bool { return b != nil && *b }
	for _, r := range in.Resources {
		after := map[string]any{}
		if r.Taggable {
			tags := map[string]any{}
			for _, k := range r.TagKeys {
				tags[k] = "v"
			}
			after["tags"] = tags
		}
		rules := func(v6 bool) []any {
			var out []any
			for _, i := range r.Ingress {
				var v4s, v6s []any
				for _, c := range i.CIDRs {
					if strings.Contains(c, ":") {
						v6s = append(v6s, c)
					} else {
						v4s = append(v4s, c)
					}
				}
				proto := i.Protocol
				if proto == "all" {
					proto = "-1"
				}
				m := map[string]any{"cidr_blocks": v4s, "from_port": json.Number(strconv.Itoa(i.FromPort)), "to_port": json.Number(strconv.Itoa(i.ToPort)), "protocol": proto}
				if v6 {
					m["ipv6_cidr_blocks"] = v6s
				}
				out = append(out, m)
			}
			return out
		}
		switch r.Type {
		case "aws_security_group":
			after["ingress"] = rules(true)
		case "aws_vpc_security_group_ingress_rule":
			if len(r.Ingress) == 1 && len(r.Ingress[0].CIDRs) == 1 {
				i := r.Ingress[0]
				key := "cidr_ipv4"
				if strings.Contains(i.CIDRs[0], ":") {
					key = "cidr_ipv6"
				}
				proto := i.Protocol
				if proto == "all" {
					proto = "-1"
				}
				after[key], after["from_port"], after["to_port"], after["ip_protocol"] = i.CIDRs[0], json.Number(strconv.Itoa(i.FromPort)), json.Number(strconv.Itoa(i.ToPort)), proto
			}
		case "azurerm_network_security_rule":
			if len(r.Ingress) == 1 {
				i := r.Ingress[0]
				var src []any
				for _, c := range i.CIDRs {
					src = append(src, c)
				}
				after["direction"], after["access"], after["source_address_prefixes"] = "Inbound", "Allow", src
				after["destination_port_range"] = strconv.Itoa(i.FromPort) + "-" + strconv.Itoa(i.ToPort)
				after["protocol"] = map[string]string{"tcp": "Tcp", "udp": "Udp", "icmp": "Icmp", "all": "*"}[i.Protocol]
			}
		case "aws_kms_key":
			after["enable_key_rotation"] = val(r.KeyRotation)
		case "aws_eks_cluster":
			cidrs := []any{}
			for _, c := range r.PublicCIDRs {
				cidrs = append(cidrs, c)
			}
			after["vpc_config"] = []any{map[string]any{"endpoint_public_access": val(r.PublicEndpoint), "public_access_cidrs": cidrs}}
			if val(r.AuditLog) {
				after["enabled_cluster_log_types"] = []any{"audit"}
			}
		case "aws_iam_policy":
			after["policy"] = doc(val(r.AllowAnyAction), val(r.AllowAnyResource))
		case "aws_iam_role":
			after["inline_policy"] = []any{map[string]any{"policy": doc(val(r.AllowAnyAction), val(r.AllowAnyResource))}}
			after["managed_policy_arns"] = []any{}
		case "aws_iam_role_policy_attachment":
			arn := "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
			if val(r.AllowAnyAction) || val(r.AllowAnyResource) {
				arn = "arn:aws:iam::aws:policy/AdministratorAccess"
			}
			after["policy_arn"] = arn
		case "aws_instance":
			after["associate_public_ip_address"] = val(r.PublicIP)
			after["root_block_device"] = []any{map[string]any{"encrypted": val(r.Encrypted)}}
		case "aws_ebs_volume":
			after["encrypted"] = val(r.Encrypted)
		case "aws_db_instance":
			after["publicly_accessible"] = val(r.PublicIP)
			after["storage_encrypted"] = val(r.Encrypted)
		case "aws_launch_template":
			after["block_device_mappings"] = []any{map[string]any{"device_name": "/dev/xvda", "ebs": []any{map[string]any{"encrypted": strconv.FormatBool(val(r.Encrypted))}}}}
			after["network_interfaces"] = []any{map[string]any{"associate_public_ip_address": strconv.FormatBool(val(r.PublicIP))}}
		case "aws_eks_node_group":
			if len(r.Ingress) > 0 {
				after["remote_access"] = []any{map[string]any{"ec2_ssh_key": "k", "source_security_group_ids": []any{}}}
			}
		case "azurerm_kubernetes_cluster_node_pool":
			after["host_encryption_enabled"] = val(r.Encrypted)
		case "azurerm_kubernetes_cluster":
			after["local_account_disabled"] = val(r.LocalAccountsDisabled)
			after["private_cluster_enabled"] = !val(r.PublicEndpoint)
			if len(r.PublicCIDRs) > 0 {
				cidrs := []any{}
				for _, c := range r.PublicCIDRs {
					cidrs = append(cidrs, c)
				}
				after["api_server_access_profile"] = []any{map[string]any{"authorized_ip_ranges": cidrs}}
			}
		case "azurerm_monitor_diagnostic_setting":
			if val(r.AuditLog) {
				after["enabled_log"] = []any{map[string]any{"category": "kube-audit"}}
			}
		case "azurerm_network_interface":
			cfg := map[string]any{"name": "ip"}
			if val(r.PublicIP) {
				cfg["public_ip_address_id"] = "/subscriptions/x/publicIPAddresses/ip"
			}
			after["ip_configuration"] = []any{cfg}
		}
		name := r.Address[strings.LastIndex(r.Address, ".")+1:]
		p.Resources = append(p.Resources, plan.Resource{
			Address: r.Address, Mode: plan.ModeManaged, Type: r.Type, Name: name,
			ProviderName: "registry.opentofu.org/hashicorp/x", Actions: []plan.Action{plan.ActionCreate},
			After: after, AfterUnknown: map[string]any{}, References: r.Refs,
		})
	}
	return p
}

// TestIaCRegoCasesRecomputed completes obligation (hp) for the iac pack
// (review of M3-T03b): the input of every ok and ko case, turned into a
// synthetic plan and recomputed by NewIaCInput, gives the same verdict
// through EvaluateIaC: a fact no extractor can produce fails here.
func TestIaCRegoCasesRecomputed(t *testing.T) {
	e, err := NewIaC()
	if err != nil {
		t.Fatal(err)
	}
	cases := captureIaCCases(t)
	if len(cases) < 37 {
		t.Fatalf("%d captured cases, want every case of the iac pack", len(cases))
	}
	for _, cc := range cases {
		var in policy.IaCInput
		if err := json.Unmarshal(cc.Input, &in); err != nil {
			t.Fatal(err)
		}
		re, err := policy.NewIaCInput(planOf(t, in), in.Context)
		if err != nil {
			t.Errorf("%s %s: recomputation refused: %v", cc.Kind, cc.ID, err)
			continue
		}
		fs, err := e.EvaluateIaC(context.Background(), re)
		if err != nil {
			t.Fatalf("EvaluateIaC: %v", err)
		}
		fired := slices.ContainsFunc(fs, func(f loopsdomain.Finding) bool { return f.Code == cc.ID })
		if fired != (cc.Kind == "ko") {
			t.Errorf("%s case of %s: recomputed input fires %v, want %v (a fact no extractor produces)", cc.Kind, cc.ID, fired, cc.Kind == "ko")
		}
	}
}

// captureIaCCases runs every test of the iac pack with lib.ok and lib.ko
// replaced by functions that print their arguments, and returns the cases.
func captureIaCCases(t *testing.T) []capturedCase {
	t.Helper()
	modules := map[string]*opaast.Module{}
	var tests []opaast.Ref
	err := fs.WalkDir(policies.IaC, "iac", func(p string, d fs.DirEntry, err error) error {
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
		t.Fatalf("compile: %v", c.Errors)
	}
	var out []capturedCase
	for _, test := range tests {
		sink := &printSink{}
		q := test.String() + " with data.rempart.iac_test.lib.ko as data.rempart.capture.capko with data.rempart.iac_test.lib.ok as data.rempart.capture.capok"
		if _, err := rego.New(rego.Compiler(c), rego.Query(q), rego.EnablePrintStatements(true), rego.PrintHook(sink)).Eval(context.Background()); err != nil {
			t.Fatalf("eval %s: %v", test, err)
		}
		for _, line := range sink.lines {
			var cc capturedCase
			if err := json.Unmarshal([]byte(line), &cc); err != nil {
				t.Fatal(err)
			}
			out = append(out, cc)
		}
	}
	return out
}
