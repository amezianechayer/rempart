package validate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
)

// tarEntry is one entry of a synthetic chart archive.
type tarEntry struct {
	name string
	body string
	typ  byte // tar.TypeReg when zero
	link string
}

// chartTgz builds a gzip-compressed tar archive of entries.
func chartTgz(t *testing.T, entries []tarEntry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.body)), Linkname: e.link}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if typ == tar.TypeDir {
			h.Mode = 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// goodChart is a chart the gate admits.
func goodChart() []tarEntry {
	return []tarEntry{
		{name: "probe/", typ: tar.TypeDir},
		{name: "probe/Chart.yaml", body: "apiVersion: v2\nname: probe\nversion: 0.1.0\n"},
		{name: "probe/values.yaml", body: "replicas: 1\n"},
		{name: "probe/templates/", typ: tar.TypeDir},
		{name: "probe/templates/deployment.yaml", body: "kind: Deployment\n"},
		{name: "probe/templates/_helpers.tpl", body: "{{- define \"x\" -}}{{- end -}}\n"},
		{name: "probe/templates/NOTES.txt", body: "notes\n"},
		{name: "probe/.helmignore", body: "*.bak\n"},
	}
}

// TestStaticGateChartArchives proves obligation (is) (T175): a chart archive
// of a bundle is read by the gate, decompression bounded, entries in a closed
// list, no link, no path out of the chart, no nested chart, exception
// annotations searched in every file; any violation refuses the tree.
func TestStaticGateChartArchives(t *testing.T) {
	judge := func(t *testing.T, tgz string) []string {
		t.Helper()
		_, findings := Judge(bundleFS(with(goodBundle(), map[string]string{"infra/charts/probe-0.1.0.tgz": tgz})), ModeBundle)
		var codes []string
		for _, f := range findings {
			codes = append(codes, f.Code)
		}
		return codes
	}
	if codes := judge(t, chartTgz(t, goodChart())); len(codes) != 0 {
		t.Fatalf("good chart: findings %q, want none", codes)
	}
	many := goodChart()
	for i := range 600 {
		many = append(many, tarEntry{name: fmt.Sprintf("probe/templates/t%d.yaml", i), body: "kind: ConfigMap\n"})
	}
	cases := map[string]struct {
		tgz  func(t *testing.T) string
		code string
	}{
		"symlink": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/templates/x.yaml", typ: tar.TypeSymlink, link: "/etc/passwd"}))
		}, code: CodeStaticFile},
		"hardlink": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/templates/x.yaml", typ: tar.TypeLink, link: "probe/values.yaml"}))
		}, code: CodeStaticFile},
		"dotdot": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/../../evil.yaml", body: "x\n"}))
		}, code: CodeStaticFile},
		"absolute": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "/etc/evil.yaml", body: "x\n"}))
		}, code: CodeStaticFile},
		"two_charts": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "other/Chart.yaml", body: "x\n"}))
		}, code: CodeStaticFile},
		"outside_list": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/bin/run.sh", body: "#!/bin/sh\n"}))
		}, code: CodeStaticFile},
		"nested_chart": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/charts/sub.tgz", body: "x"}))
		}, code: CodeStaticFile},
		"no_chart_yaml": {tgz: func(t *testing.T) string { return chartTgz(t, goodChart()[2:]) }, code: CodeStaticFile},
		"too_many":      {tgz: func(t *testing.T) string { return chartTgz(t, many) }, code: CodeStaticFile},
		"bomb": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/templates/big.yaml", body: strings.Repeat("a", 9<<20)}))
		}, code: CodeStaticFile},
		"not_utf8": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/templates/x.yaml", body: "\xff\xfe"}))
		}, code: CodeStaticFile},
		"not_gzip": {tgz: func(*testing.T) string { return "not a gzip archive" }, code: CodeStaticFile},
		"trailing": {tgz: func(t *testing.T) string { return chartTgz(t, goodChart()) + chartTgz(t, goodChart()) }, code: CodeStaticFile},
		"duplicate": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/values.yaml", body: "y: 2\n"}))
		}, code: CodeStaticFile},
		"annotation": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart(), tarEntry{name: "probe/templates/x.yaml", body: "# checkov:skip=CKV_K8S_1\n"}))
		}, code: CodeForbiddenException},
		"annotation_values": {tgz: func(t *testing.T) string {
			return chartTgz(t, append(goodChart()[:2], tarEntry{name: "probe/values.yaml", body: "# trivy:ignore:AVD-KSV-0001\n"}))
		}, code: CodeForbiddenException},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			codes := judge(t, c.tgz(t))
			found := false
			for _, code := range codes {
				found = found || code == c.code
			}
			if !found {
				t.Errorf("findings %q, want %s", codes, c.code)
			}
		})
	}
}

// TestStaticGateAzurermHelm proves obligation (it) (T177): the azurerm
// provider authenticates neither through the CLI of the host nor through a
// managed identity (use_cli = false and use_msi = false, literal, required);
// helm_release has a closed list of attributes, no postrender, no repository
// file, a chart under ./charts of the root only.
func TestStaticGateAzurermHelm(t *testing.T) {
	const azProvider = `provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
%s}
`
	const helmBase = `resource "helm_release" "r" {
  name      = "probe"
  namespace = "probe"
%s}
`
	judge := func(t *testing.T, file, src string) []string {
		t.Helper()
		_, findings := Judge(bundleFS(with(goodBundle(), map[string]string{file: src})), ModeBundle)
		var out []string
		for _, f := range findings {
			out = append(out, f.Code+": "+f.Message)
		}
		return out
	}
	accepted := map[string]string{
		"azurerm_forced":   fmt.Sprintf(azProvider, "  use_cli = false\n  use_msi = false\n"),
		"helm_module_path": fmt.Sprintf(helmBase, "  chart = \"${path.module}/charts/probe-0.1.0.tgz\"\n  values = [file(\"x\")]\n"),
		"helm_relative":    fmt.Sprintf(helmBase, "  chart = \"./charts/probe-0.1.0.tgz\"\n  create_namespace = true\n  atomic = true\n  timeout = 300\n"),
	}
	accepted["helm_module_path"] = fmt.Sprintf(helmBase, "  chart = \"${path.module}/charts/probe-0.1.0.tgz\"\n")
	for name, src := range accepted {
		t.Run(name, func(t *testing.T) {
			if got := judge(t, "infra/extra.tf", src); len(got) != 0 {
				t.Errorf("findings %q, want none", got)
			}
		})
	}
	refused := map[string]string{
		"azurerm_no_flags":    fmt.Sprintf(azProvider, ""),
		"azurerm_cli_true":    fmt.Sprintf(azProvider, "  use_cli = true\n  use_msi = false\n"),
		"azurerm_msi_missing": fmt.Sprintf(azProvider, "  use_cli = false\n"),
		"azurerm_cli_var":     fmt.Sprintf(azProvider, "  use_cli = var.cli\n  use_msi = false\n"),
		"azurerm_oidc":        fmt.Sprintf(azProvider, "  use_cli = false\n  use_msi = false\n  use_oidc = true\n"),
		"helm_postrender":     fmt.Sprintf(helmBase, "  chart = \"./charts/probe-0.1.0.tgz\"\n  postrender = { binary_path = \"/bin/sh\" }\n"),
		"helm_postrender_blk": fmt.Sprintf(helmBase, "  chart = \"./charts/probe-0.1.0.tgz\"\n  postrender {\n    binary_path = \"/bin/sh\"\n  }\n"),
		"helm_key_file":       fmt.Sprintf(helmBase, "  chart = \"./charts/probe-0.1.0.tgz\"\n  repository_key_file = \"/root/.ssh/id_rsa\"\n"),
		"helm_ca_file":        fmt.Sprintf(helmBase, "  chart = \"./charts/probe-0.1.0.tgz\"\n  repository_ca_file = \"/etc/ssl/x\"\n"),
		"helm_repository":     fmt.Sprintf(helmBase, "  chart = \"probe\"\n  repository = \"https://charts.example\"\n"),
		"helm_chart_url":      fmt.Sprintf(helmBase, "  chart = \"https://charts.example/probe-0.1.0.tgz\"\n"),
		"helm_chart_up":       fmt.Sprintf(helmBase, "  chart = \"../charts/probe-0.1.0.tgz\"\n"),
		"helm_chart_var":      fmt.Sprintf(helmBase, "  chart = var.chart\n"),
		"helm_chart_missing":  fmt.Sprintf(helmBase, ""),
		"helm_unknown_attr":   fmt.Sprintf(helmBase, "  chart = \"./charts/probe-0.1.0.tgz\"\n  dependency_update = true\n"),
	}
	for name, src := range refused {
		t.Run(name, func(t *testing.T) {
			if got := judge(t, "infra/extra.tf", src); len(got) == 0 {
				t.Errorf("no finding, want a refusal")
			}
		})
	}
}

// TestStaticGateOfflineSwitch proves the fix of the first high finding of
// the review of M3-T03b (offline switch diverted): var.rempart_offline_plan
// is admitted only as the whole expression of the skip_* attributes of an
// aws provider of a root, and its variable block is exactly type = bool and
// default = false; anywhere else the plan judged could differ from the plan
// applied, and the tree is refused.
func TestStaticGateOfflineSwitch(t *testing.T) {
	if _, findings := Judge(bundleFS(goodBundle()), ModeBundle); len(findings) != 0 {
		t.Fatalf("good bundle: %+v, want admitted", findings)
	}
	main := goodBundle()["infra/main.tf"]
	refused := map[string]map[string]string{
		"resource_conditional": {"infra/x.tf": "resource \"aws_vpc_security_group_ingress_rule\" \"r\" {\n  cidr_ipv4 = var.rempart_offline_plan ? \"10.0.0.0/16\" : \"0.0.0.0/0\"\n  from_port = 5432\n}\n"},
		"local":                {"infra/x.tf": "locals {\n  open = var.rempart_offline_plan\n}\n"},
		"output":               {"infra/x.tf": "output \"o\" {\n  value = var.rempart_offline_plan\n}\n"},
		"count":                {"infra/x.tf": "resource \"aws_vpc\" \"v\" {\n  count = var.rempart_offline_plan ? 0 : 1\n}\n"},
		"negated_skip":         {"infra/main.tf": strings.Replace(main, "skip_credentials_validation = var.rempart_offline_plan", "skip_credentials_validation = !var.rempart_offline_plan", 1)},
		"provider_region":      {"infra/main.tf": strings.Replace(main, "region                      = var.region", "region                      = var.rempart_offline_plan ? \"eu-west-3\" : var.region", 1)},
		"default_true":         {"infra/main.tf": strings.Replace(main, "default = false", "default = true", 1)},
		"variable_validation":  {"infra/main.tf": strings.Replace(main, "  type    = bool\n  default = false\n", "  type    = bool\n  default = false\n  nullable = true\n", 1)},
		"module_argument":      {"infra/x.tf": "module \"m\" {\n  source = \"./modules/aws-network\"\n  open   = var.rempart_offline_plan\n}\n"},
	}
	for name, extra := range refused {
		t.Run(name, func(t *testing.T) {
			files := with(goodBundle(), extra)
			if files["infra/main.tf"] == main && name != "resource_conditional" && strings.HasPrefix(name, "negated") {
				t.Fatal("mutation did not apply")
			}
			if _, findings := Judge(bundleFS(files), ModeBundle); len(findings) == 0 {
				t.Errorf("no finding, want the offline switch refused outside the skip_* attributes")
			}
		})
	}
	t.Run("module_reference", func(t *testing.T) {
		files := goodModule()
		for p, src := range files {
			if strings.HasSuffix(p, "main.tf") {
				files[p] = src + "\nlocals {\n  x = var.rempart_offline_plan\n}\n"
				break
			}
		}
		if _, findings := Judge(moduleFS(files), ModeModule); len(findings) == 0 {
			t.Errorf("module referencing the offline switch: no finding")
		}
	})
}

// TestStaticGateChartDotDot proves a low finding of the review of M3-T03b: a
// chart entry under .. or . is refused.
func TestStaticGateChartDotDot(t *testing.T) {
	for _, top := range []string{"..", "."} {
		tgz := chartTgz(t, []tarEntry{
			{name: top + "/Chart.yaml", body: "apiVersion: v2\nname: probe\nversion: 0.1.0\n"},
			{name: top + "/templates/a.yaml", body: "kind: ConfigMap\n"},
		})
		_, findings := Judge(bundleFS(with(goodBundle(), map[string]string{"infra/charts/probe-0.1.0.tgz": tgz})), ModeBundle)
		if len(find(findings, CodeStaticFile)) == 0 {
			t.Errorf("chart under %q: findings %+v, want STATIC_FILE", top, findings)
		}
	}
}
