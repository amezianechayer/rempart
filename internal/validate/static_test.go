package validate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
)

// ADR 0014 D7 (T30, T142 to T144): the static gate works on the parsed tree,
// in allow-lists, before any tool, and returns every violation.

// goodBundle is a bundle the gate admits: one root, one vendored module.
func goodBundle() map[string]string {
	return map[string]string{
		"README.md": "# Bundle\n",
		"infra/main.tf": `terraform {
  required_version = "1.13.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.20.0"
    }
  }
}

provider "aws" {
  region                      = var.region
  skip_credentials_validation = var.rempart_offline_plan
  skip_requesting_account_id  = var.rempart_offline_plan
  default_tags {
    tags = { owner = var.rempart_owner }
  }
}

variable "region" {
  type = string
}

variable "rempart_owner" {
  type = string
}

variable "rempart_offline_plan" {
  type    = bool
  default = false
}

locals {
  name = lower(format("%s-net", var.rempart_owner))
}

module "net" {
  source = "./modules/aws-network"
  cidr   = cidrsubnet("10.0.0.0/8", 8, 1)
  name   = local.name
}

output "vpc_id" {
  value = module.net.vpc_id
}
`,
		"infra/.terraform.lock.hcl": "# rendered by the chain from the lock of the repository\n",
		"infra/modules/aws-network/main.tf": `resource "aws_vpc" "this" {
  cidr_block = var.cidr
  tags       = merge({ Name = var.name }, {})
  lifecycle {
    prevent_destroy = false
  }
}

data "aws_iam_policy_document" "read" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::bucket/*"]
  }
}

variable "cidr" {
  type = string
}

variable "name" {
  type = string
}

output "vpc_id" {
  value = aws_vpc.this.id
}
`,
		"infra/modules/aws-network/README.md": "# aws-network\n",
	}
}

// goodModule is an internal module the gate admits in module mode.
func goodModule() map[string]string {
	return map[string]string{
		"main.tf": `resource "aws_vpc" "this" {
  cidr_block = var.cidr
}

variable "cidr" {
  type = string
}

output "vpc_id" {
  value = aws_vpc.this.id
}
`,
		"README.md":   "# aws-network\n",
		"SECURITY.md": "# Security\n",
		"tests/main.tftest.hcl": `mock_provider "aws" {}

run "plan" {
  command = plan
}
`,
		"examples/basic/main.tf": `provider "aws" {
  region = "eu-west-3"
}

module "net" {
  source = "../.."
  cidr   = "10.0.0.0/16"
}
`,
	}
}

// manifest returns the manifest of D5 for files: every path with its SHA-256.
func manifest(files map[string]string) string {
	m := map[string]string{}
	for p, c := range files {
		sum := sha256.Sum256([]byte(c))
		m[p] = hex.EncodeToString(sum[:])
	}
	raw, err := json.Marshal(map[string]any{"schema_version": "1", "files": m})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// bundleFS returns files as a bundle, with their manifest.
func bundleFS(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{ManifestName: &fstest.MapFile{Data: []byte(manifest(files)), Mode: 0o444}}
	for p, c := range files {
		fsys[p] = &fstest.MapFile{Data: []byte(c), Mode: 0o444}
	}
	return fsys
}

// moduleFS returns files as a module tree.
func moduleFS(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for p, c := range files {
		fsys[p] = &fstest.MapFile{Data: []byte(c), Mode: 0o444}
	}
	return fsys
}

// with returns a copy of base plus extra.
func with(base map[string]string, extra map[string]string) map[string]string {
	out := maps.Clone(base)
	maps.Copy(out, extra)
	return out
}

// find returns the findings of code in f.
func find(f []loopsdomain.Finding, code string) []loopsdomain.Finding {
	var out []loopsdomain.Finding
	for _, x := range f {
		if x.Code == code {
			out = append(out, x)
		}
	}
	return out
}

// requireFinding asserts a critical finding code of the gate on file.
func requireFinding(t *testing.T, got []loopsdomain.Finding, code, file string) {
	t.Helper()
	for _, x := range find(got, code) {
		if x.File == file {
			if x.Severity != loopsdomain.SeverityCritical || x.Source != "rempart" {
				t.Errorf("%s on %s: severity %q, source %q; want critical from rempart", code, file, x.Severity, x.Source)
			}
			return
		}
	}
	t.Errorf("no %s on %s; got %+v", code, file, got)
}

func TestStaticGateControls(t *testing.T) {
	if got := Static(bundleFS(goodBundle()), ModeBundle); len(got) != 0 {
		t.Errorf("good bundle: %+v, want no finding", got)
	}
	if got := Static(moduleFS(goodModule()), ModeModule); len(got) != 0 {
		t.Errorf("good module: %+v, want no finding", got)
	}
}

func TestStaticGateForbiddenAnnotations(t *testing.T) {
	annotations := []string{
		"checkov:skip=CKV_AWS_1:reason", "bridgecrew:skip=CKV_AWS_1", "trivy:ignore:AVD-AWS-0086",
		"tflint-ignore: aws_instance_invalid_type", "tfsec:ignore:aws-s3-enable-versioning", "#nosec",
	}
	styles := []string{"# %s", "// %s", "/* %s */"}
	for _, a := range annotations {
		for si, style := range styles {
			for _, text := range []string{a, strings.ToUpper(a)} {
				name := fmt.Sprintf("%s/style%d/%s", strings.SplitN(a, ":", 2)[0], si, map[bool]string{true: "lower", false: "upper"}[text == a])
				t.Run(name, func(t *testing.T) {
					comment := fmt.Sprintf(style, text)
					// Line 3 of the module, in the root and in a vendored module.
					for _, file := range []string{"infra/main.tf", "infra/modules/aws-network/main.tf"} {
						files := goodBundle()
						lines := strings.SplitN(files[file], "\n", 3)
						files[file] = lines[0] + "\n" + lines[1] + "\n" + comment + "\n" + lines[2]
						got := Static(bundleFS(files), ModeBundle)
						requireFinding(t, got, CodeForbiddenException, file)
						for _, x := range find(got, CodeForbiddenException) {
							if x.File == file && x.Line != 3 {
								t.Errorf("%s: line %d, want 3", file, x.Line)
							}
						}
					}
				})
			}
		}
	}
	t.Run("inside_a_heredoc", func(t *testing.T) {
		// Checkov reads its annotations on raw lines, strings included.
		files := with(goodBundle(), map[string]string{"infra/notes.tf": "locals {\n  note = <<EOT\n#checkov:skip=CKV_AWS_1\nEOT\n}\n"})
		requireFinding(t, Static(bundleFS(files), ModeBundle), CodeForbiddenException, "infra/notes.tf")
	})
	t.Run("module_tests", func(t *testing.T) {
		files := with(goodModule(), map[string]string{"tests/main.tftest.hcl": "# trivy:ignore:AVD-AWS-0001\nrun \"plan\" {\n  command = plan\n}\n"})
		requireFinding(t, Static(moduleFS(files), ModeModule), CodeForbiddenException, "tests/main.tftest.hcl")
	})
	t.Run("all_returned", func(t *testing.T) {
		files := with(goodBundle(), map[string]string{"infra/x.tf": "# checkov:skip=A\n# tfsec:ignore:b\n// TRIVY:IGNORE:c\n/* tflint-ignore: d */\n# #nosec\n"})
		if n := len(find(Static(bundleFS(files), ModeBundle), CodeForbiddenException)); n != 5 {
			t.Errorf("%d FORBIDDEN_EXCEPTION, want 5 (one per annotation)", n)
		}
	})
	for _, cfg := range []string{".tflint.hcl", ".checkov.yaml", ".checkov.yml", ".trivyignore", ".trivyignore.yaml", "trivy.yaml", "trivy.yml"} {
		for _, dir := range []string{"", "infra/"} {
			t.Run("config_"+dir+cfg, func(t *testing.T) {
				files := with(goodBundle(), map[string]string{dir + cfg: "x\n"})
				requireFinding(t, Static(bundleFS(files), ModeBundle), CodeForbiddenException, dir+cfg)
			})
		}
	}
}

func TestStaticGateRefusesCodeExecution(t *testing.T) {
	cases := []struct {
		name      string
		mode      Mode
		extra     map[string]string
		code      string
		file      string
		symlink   string // a path added as a symbolic link
		afterSeal map[string]string
	}{
		{name: "data_external", extra: map[string]string{"infra/x.tf": "data \"external\" \"x\" {\n  program = [\"sh\"]\n}\n"}, code: CodeStaticDataSource},
		{name: "data_http", extra: map[string]string{"infra/x.tf": "data \"http\" \"x\" {\n  url = \"https://example.com\"\n}\n"}, code: CodeStaticDataSource},
		{name: "data_remote_state", extra: map[string]string{"infra/x.tf": "data \"terraform_remote_state\" \"x\" {\n  backend = \"s3\"\n}\n"}, code: CodeStaticDataSource},
		{name: "data_api_call", extra: map[string]string{"infra/x.tf": "data \"aws_caller_identity\" \"x\" {}\n"}, code: CodeStaticDataSource},
		{name: "provisioner", extra: map[string]string{"infra/x.tf": "resource \"aws_instance\" \"x\" {\n  provisioner \"local-exec\" {\n    command = \"id\"\n  }\n}\n"}, code: CodeStaticBlock},
		{name: "connection", extra: map[string]string{"infra/x.tf": "resource \"aws_instance\" \"x\" {\n  connection {\n    host = \"h\"\n  }\n}\n"}, code: CodeStaticBlock},
		{name: "terraform_data_provisioner", extra: map[string]string{"infra/x.tf": "resource \"terraform_data\" \"x\" {\n  provisioner \"local-exec\" {\n    command = \"id\"\n  }\n}\n"}, code: CodeStaticBlock},
		{name: "local_file", extra: map[string]string{"infra/x.tf": "resource \"local_file\" \"x\" {\n  content  = \"a\"\n  filename = \"/tmp/a\"\n}\n"}, code: CodeStaticResource},
		{name: "local_sensitive_file", extra: map[string]string{"infra/x.tf": "resource \"local_sensitive_file\" \"x\" {\n  content  = \"a\"\n  filename = \"/tmp/a\"\n}\n"}, code: CodeStaticResource},
		{name: "backend", extra: map[string]string{"infra/x.tf": "terraform {\n  backend \"s3\" {}\n}\n"}, code: CodeStaticBlock},
		{name: "cloud", extra: map[string]string{"infra/x.tf": "terraform {\n  cloud {}\n}\n"}, code: CodeStaticBlock},
		{name: "encryption", extra: map[string]string{"infra/x.tf": "terraform {\n  encryption {}\n}\n"}, code: CodeStaticBlock},
		{name: "import", extra: map[string]string{"infra/x.tf": "import {\n  to = aws_vpc.x\n  id = \"vpc-1\"\n}\n"}, code: CodeStaticBlock},
		{name: "removed", extra: map[string]string{"infra/x.tf": "removed {\n  from = aws_vpc.x\n}\n"}, code: CodeStaticBlock},
		{name: "check", extra: map[string]string{"infra/x.tf": "check \"x\" {\n  assert {\n    condition     = true\n    error_message = \"x\"\n  }\n}\n"}, code: CodeStaticBlock},
		{name: "ephemeral", extra: map[string]string{"infra/x.tf": "ephemeral \"aws_secretsmanager_secret_version\" \"x\" {}\n"}, code: CodeStaticBlock},
		{name: "moved", extra: map[string]string{"infra/x.tf": "moved {\n  from = aws_vpc.a\n  to   = aws_vpc.b\n}\n"}, code: CodeStaticBlock},
		{name: "provider_in_vendored_module", extra: map[string]string{"infra/modules/aws-network/p.tf": "provider \"aws\" {\n  region = \"eu-west-3\"\n}\n"}, code: CodeStaticBlock},
		{name: "provider_unknown", extra: map[string]string{"infra/x.tf": "provider \"local\" {}\n"}, code: CodeStaticBlock},
		// Review of M3-T03a, high finding 1 (T171): the test files of a module
		// are judged in a closed list of their own.
		{name: "test_provider", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "provider \"aws\" {\n  shared_config_files = [\"/etc/passwd\"]\n}\n"}, code: CodeStaticBlock},
		{name: "test_remote_module", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "run \"a\" {\n  command = plan\n  module {\n    source = \"git::https://example.invalid/x.git\"\n  }\n}\n"}, code: CodeStaticModuleSource},
		{name: "test_module_version", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "run \"a\" {\n  command = plan\n  module {\n    source  = \"./examples/basic\"\n    version = \"1.0.0\"\n  }\n}\n"}, code: CodeStaticModuleSource},
		{name: "test_command_apply", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "run \"a\" {\n  command = apply\n}\n"}, code: CodeStaticAttribute},
		{name: "test_command_default_apply", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "run \"a\" {\n  variables {\n    cidr = \"10.0.0.0/16\"\n  }\n}\n"}, code: CodeStaticAttribute},
		{name: "test_plan_options", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "run \"a\" {\n  command = plan\n  plan_options {\n    refresh = true\n  }\n}\n"}, code: CodeStaticBlock},
		{name: "test_mock_provider_source", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "mock_provider \"aws\" {\n  source = \"./mocks\"\n}\n"}, code: CodeStaticAttribute},
		{name: "test_mock_provider_unknown", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "mock_provider \"local\" {}\n"}, code: CodeStaticBlock},
		{name: "test_top_block", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "terraform {\n  required_version = \"1.13.2\"\n}\n"}, code: CodeStaticBlock},
		{name: "test_top_attribute", mode: ModeModule, extra: map[string]string{"tests/a.tftest.hcl": "x = 1\n"}, code: CodeStaticAttribute},
		{name: "provider_in_module_mode", mode: ModeModule, extra: map[string]string{"p.tf": "provider \"aws\" {\n  region = \"eu-west-3\"\n}\n"}, code: CodeStaticBlock, file: "p.tf"},
		{name: "required_provider_source", extra: map[string]string{"infra/x.tf": "terraform {\n  required_providers {\n    local = {\n      source  = \"hashicorp/local\"\n      version = \"2.5.3\"\n    }\n  }\n}\n"}, code: CodeStaticAttribute},
		{name: "required_provider_range", extra: map[string]string{"infra/x.tf": "terraform {\n  required_providers {\n    aws = {\n      source  = \"hashicorp/aws\"\n      version = \"~> 6.0\"\n    }\n  }\n}\n"}, code: CodeStaticAttribute},
		{name: "parse_error", extra: map[string]string{"infra/x.tf": "resource \"aws_vpc\" \"x\" {\n"}, code: CodeStaticParse},
		{name: "tofu_file", extra: map[string]string{"infra/main.tofu": "locals {}\n"}, code: CodeStaticFile},
		{name: "override", extra: map[string]string{"infra/x_override.tf": "locals {}\n"}, code: CodeStaticFile},
		{name: "override_plain", extra: map[string]string{"infra/override.tf": "locals {}\n"}, code: CodeStaticFile},
		{name: "json", extra: map[string]string{"infra/main.tf.json": "{}\n"}, code: CodeStaticFile},
		{name: "terraformrc", extra: map[string]string{".terraformrc": "x\n"}, code: CodeStaticFile},
		{name: "terraform_rc", extra: map[string]string{"infra/terraform.rc": "x\n"}, code: CodeStaticFile},
		{name: "dot_terraform", extra: map[string]string{"infra/.terraform/providers/x": "x\n"}, code: CodeStaticFile},
		{name: "outside_roots", extra: map[string]string{"other/main.tf": "locals {}\n"}, code: CodeStaticFile},
		{name: "non_utf8", extra: map[string]string{"infra/x.tf": "locals {\n  a = \"\xff\xfe\"\n}\n"}, code: CodeStaticFile},
		{name: "oversize", extra: map[string]string{"infra/x.tf": "locals {}\n" + strings.Repeat("#", 1<<20)}, code: CodeStaticFile},
		{name: "symlink", symlink: "infra/link.tf", code: CodeStaticFile},
		{name: "not_in_manifest", afterSeal: map[string]string{"infra/late.tf": "locals {}\n"}, code: CodeStaticFile, file: "infra/late.tf"},
		{name: "tampered_module", afterSeal: map[string]string{"infra/modules/aws-network/main.tf": "resource \"aws_vpc\" \"this\" {}\n"}, code: CodeModuleTampered, file: "infra/modules/aws-network/main.tf"},
	}
	for _, fn := range []string{
		`file("x")`, `filebase64("x")`, `fileset(".", "*")`, `templatefile("x", {})`, `templatestring("x", {})`,
		`pathexpand("~")`, `abspath(".")`, `timestamp()`, `plantimestamp()`, `uuid()`, `uuidv5("dns", "x")`,
		`bcrypt("x")`, `provider::aws::arn_parse("arn:aws:s3:::b")`,
	} {
		name := "function_" + strings.NewReplacer("::", "_", "(", "", ")", "", `"`, "", ",", "", " ", "", "{", "", "}", "", ".", "", "~", "", "*", "").Replace(fn)
		cases = append(cases, struct {
			name      string
			mode      Mode
			extra     map[string]string
			code      string
			file      string
			symlink   string
			afterSeal map[string]string
		}{name: name, extra: map[string]string{"infra/x.tf": "resource \"aws_vpc\" \"x\" {\n  tags = {\n    a = " + fn + "\n  }\n}\n"}, code: CodeStaticFunction})
	}
	for _, attr := range []string{
		"endpoints {\n    s3 = \"http://localhost\"\n  }", "assume_role {\n    role_arn = \"arn:aws:iam::1:role/x\"\n  }",
		"assume_role_with_web_identity {\n    role_arn = \"x\"\n  }", "profile = \"x\"", "access_key = \"x\"", "secret_key = \"x\"",
		"token = \"x\"", "shared_credentials_files = [\"x\"]", "shared_config_files = [\"x\"]",
	} {
		name := "provider_attr_" + strings.Fields(attr)[0]
		cases = append(cases, struct {
			name      string
			mode      Mode
			extra     map[string]string
			code      string
			file      string
			symlink   string
			afterSeal map[string]string
		}{name: name, extra: map[string]string{"infra/p.tf": "provider \"aws\" {\n  alias  = \"other\"\n  region = \"eu-west-3\"\n  " + attr + "\n}\n"}, code: CodeStaticAttribute, file: "infra/p.tf"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mode := c.mode
			if mode == "" {
				mode = ModeBundle
			}
			var fsys fstest.MapFS
			if mode == ModeBundle {
				fsys = bundleFS(with(goodBundle(), c.extra))
			} else {
				fsys = moduleFS(with(goodModule(), c.extra))
			}
			for p, content := range c.afterSeal {
				fsys[p] = &fstest.MapFile{Data: []byte(content), Mode: 0o444}
			}
			if c.symlink != "" {
				fsys[c.symlink] = &fstest.MapFile{Data: []byte("../etc/passwd"), Mode: fs.ModeSymlink | 0o777}
			}
			file := c.file
			if file == "" {
				switch {
				case c.symlink != "":
					file = c.symlink
				case len(c.extra) == 1:
					file = slices.Collect(maps.Keys(c.extra))[0]
				}
			}
			got := Static(fsys, mode)
			if c.name == "dot_terraform" {
				// The directory itself, or the file under it, is refused.
				if len(find(got, CodeStaticFile)) == 0 {
					t.Errorf("no STATIC_FILE for .terraform/; got %+v", got)
				}
				return
			}
			requireFinding(t, got, c.code, file)
		})
	}
	t.Run("empty_bundle", func(t *testing.T) {
		// Obligation (ja): a bundle without any file of a root is refused.
		requireFinding(t, Static(bundleFS(map[string]string{"README.md": "# x\n"}), ModeBundle), CodeStaticFile, ".")
	})
	t.Run("empty_module", func(t *testing.T) {
		requireFinding(t, Static(moduleFS(map[string]string{"README.md": "# x\n"}), ModeModule), CodeStaticFile, ".")
	})
	t.Run("solver_obligation_refused", func(t *testing.T) {
		// Obligation (jt): toolexec admits obligation.smt2 at the root of a
		// workspace for the solver; a bundle or a module never brings one.
		requireFinding(t, Static(bundleFS(with(goodBundle(), map[string]string{"obligation.smt2": "(check-sat)\n"})), ModeBundle), CodeStaticFile, "obligation.smt2")
		requireFinding(t, Static(moduleFS(map[string]string{"main.tf": "locals {}\n", "obligation.smt2": "(check-sat)\n"}), ModeModule), CodeStaticFile, "obligation.smt2")
	})
	t.Run("tree_over_its_bound", func(t *testing.T) {
		// Obligation (iz): a total budget for the tree.
		files := goodBundle()
		for i := range 65 {
			files[fmt.Sprintf("infra/pad%02d.tf", i)] = "locals {}\n" + strings.Repeat("#", 1<<20-20)
		}
		requireFinding(t, Static(bundleFS(files), ModeBundle), CodeStaticFile, ".")
	})
	t.Run("file_swapped_for_a_pipe", func(t *testing.T) {
		// Obligation (iz): the kind of a file is checked on the opened file.
		got := Static(pipeFS{bundleFS(goodBundle()), "infra/main.tf"}, ModeBundle)
		requireFinding(t, got, CodeStaticFile, "infra/main.tf")
	})
	t.Run("missing_manifest", func(t *testing.T) {
		fsys := bundleFS(goodBundle())
		delete(fsys, ManifestName)
		requireFinding(t, Static(fsys, ModeBundle), CodeStaticFile, ManifestName)
	})
	t.Run("every_violation_returned", func(t *testing.T) {
		files := with(goodBundle(), map[string]string{"infra/x.tf": "terraform {\n  backend \"s3\" {}\n}\n\nlocals {\n  a = file(\"x\")\n}\n\nresource \"aws_instance\" \"x\" {\n  provisioner \"local-exec\" {\n    command = \"id\"\n  }\n}\n"})
		got := Static(bundleFS(files), ModeBundle)
		if len(find(got, CodeStaticBlock)) < 2 || len(find(got, CodeStaticFunction)) < 1 {
			t.Errorf("want the backend, the provisioner and the function, got %+v", got)
		}
	})
}

func TestStaticGateModuleSources(t *testing.T) {
	for _, c := range []struct{ name, source, extra string }{
		{"git", `"git::https://example.com/m.git"`, ""},
		{"github", `"github.com/org/m"`, ""},
		{"registry", `"hashicorp/consul/aws"`, ""},
		{"http", `"https://example.com/m.zip"`, ""},
		{"s3", `"s3::https://s3.amazonaws.com/b/m.zip"`, ""},
		{"parent", `"../other"`, ""},
		{"missing", `"./modules/missing"`, ""},
		{"not_clean", `"./modules/../modules/aws-network"`, ""},
		{"expression", `var.src`, ""},
		{"version_range", `"./modules/aws-network"`, "  version = \"~> 1.0\"\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := with(goodBundle(), map[string]string{"infra/m.tf": "module \"m\" {\n  source = " + c.source + "\n" + c.extra + "}\n"})
			requireFinding(t, Static(bundleFS(files), ModeBundle), CodeStaticModuleSource, "infra/m.tf")
		})
	}
	t.Run("module_mode_example_parent_admitted", func(t *testing.T) {
		if got := Static(moduleFS(goodModule()), ModeModule); len(got) != 0 {
			t.Errorf("examples/basic with source ../..: %+v, want no finding", got)
		}
	})
	t.Run("module_mode_example_too_far", func(t *testing.T) {
		files := with(goodModule(), map[string]string{"examples/basic/main.tf": "module \"net\" {\n  source = \"../../..\"\n}\n"})
		requireFinding(t, Static(moduleFS(files), ModeModule), CodeStaticModuleSource, "examples/basic/main.tf")
	})
	t.Run("module_mode_call_outside_examples", func(t *testing.T) {
		files := with(goodModule(), map[string]string{"sub.tf": "module \"x\" {\n  source = \"./sub\"\n}\n"})
		requireFinding(t, Static(moduleFS(files), ModeModule), CodeStaticModuleSource, "sub.tf")
	})
	t.Run("module_mode_test_local_example_admitted", func(t *testing.T) {
		files := with(goodModule(), map[string]string{"tests/b.tftest.hcl": "variables {\n  cidr = \"10.0.0.0/16\"\n}\n\nmock_provider \"aws\" {\n  mock_resource \"aws_vpc\" {\n    defaults = {\n      id = \"vpc-1\"\n    }\n  }\n}\n\noverride_resource {\n  target = aws_vpc.this\n  values = {\n    id = \"vpc-2\"\n  }\n}\n\nrun \"example\" {\n  command = plan\n  module {\n    source = \"./examples/basic\"\n  }\n  assert {\n    condition     = true\n    error_message = \"x\"\n  }\n}\n"})
		if got := Static(moduleFS(files), ModeModule); len(got) != 0 {
			t.Errorf("admitted test file: %+v, want no finding", got)
		}
	})
	t.Run("module_mode_other_example", func(t *testing.T) {
		files := with(goodModule(), map[string]string{"examples/full/main.tf": "locals {}\n"})
		requireFinding(t, Static(moduleFS(files), ModeModule), CodeStaticFile, "examples/full/main.tf")
	})
}

// pipeFS lists name as a regular file but opens it as a named pipe: a file
// swapped between the listing and the opening.
type pipeFS struct {
	fstest.MapFS
	name string
}

type pipeFile struct{ fs.File }

type pipeInfo struct{ fs.FileInfo }

func (pipeInfo) Mode() fs.FileMode { return fs.ModeNamedPipe | 0o644 }

func (f pipeFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	return pipeInfo{info}, err
}

func (p pipeFS) Open(name string) (fs.File, error) {
	f, err := p.MapFS.Open(name)
	if err != nil || name != p.name {
		return f, err
	}
	return pipeFile{f}, nil
}

func (p pipeFS) ReadFile(name string) ([]byte, error) { return fs.ReadFile(struct{ fs.FS }{p}, name) }
