package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ADR 0014 D6: rempart check [--module] [--static] [--json] <dossier>, exit
// codes 0 (no blocking finding), 1 (findings), 2 (usage).

const validateTestdata = "../../internal/validate/testdata"

// checkReport is the JSON output of rempart check.
type checkReport struct {
	OK       bool `json:"ok"`
	Findings []struct {
		Code     string `json:"code"`
		Severity string `json:"severity"`
		Source   string `json:"source"`
	} `json:"findings"`
	Stages []struct {
		Stage  string `json:"stage"`
		Status string `json:"status"`
	} `json:"stages"`
}

func runCheck(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(append([]string{"check"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func decodeCheck(t *testing.T, out string) checkReport {
	t.Helper()
	var r checkReport
	dec := json.NewDecoder(strings.NewReader(out))
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("JSON output %q: %v", out, err)
	}
	return r
}

// writeTree writes files under a new directory; with a manifest, as a bundle.
func writeTree(t *testing.T, files map[string]string, bundle bool) string {
	t.Helper()
	dir := t.TempDir()
	sums := map[string]string{}
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(content))
		sums[rel] = hex.EncodeToString(sum[:])
	}
	if bundle {
		raw, err := json.Marshal(map[string]any{"schema_version": "1", "files": sums})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "rempart-bundle.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const goodRoot = `terraform {
  required_version = "1.13.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.20.0"
    }
  }
}

resource "aws_vpc" "this" {
  cidr_block = "10.0.0.0/16"
}
`

func TestCheckCommand(t *testing.T) {
	t.Run("static_forbidden_annotation", func(t *testing.T) {
		code, out, _ := runCheck(t, "--static", "--json", filepath.Join(validateTestdata, "forbidden-annotation"))
		r := decodeCheck(t, out)
		n := 0
		for _, f := range r.Findings {
			if f.Code == "FORBIDDEN_EXCEPTION" && f.Severity == "critical" {
				n++
			}
		}
		if code != 1 || r.OK || n < 5 {
			t.Errorf("exit %d, ok %v, %d FORBIDDEN_EXCEPTION; want 1, false, at least 5", code, r.OK, n)
		}
		if len(r.Stages) != 1 || r.Stages[0].Stage != "static" || r.Stages[0].Status != "findings" {
			t.Errorf("stages %+v, want the static stage only, with findings", r.Stages)
		}
	})
	t.Run("full_code_exec_short_circuits", func(t *testing.T) {
		// Criterion 4: no stage but static runs on a refused tree, whatever
		// the toolchain.
		t.Setenv("REMPART_IAC_CACHE", t.TempDir())
		code, out, _ := runCheck(t, "--json", filepath.Join(validateTestdata, "code-exec"))
		r := decodeCheck(t, out)
		if code != 1 || r.OK || len(r.Stages) < 2 {
			t.Fatalf("exit %d, ok %v, stages %+v", code, r.OK, r.Stages)
		}
		for _, s := range r.Stages {
			if s.Stage != "static" && s.Status != "skipped" {
				t.Errorf("stage %s: %s, want skipped", s.Stage, s.Status)
			}
		}
	})
	t.Run("static_good_bundle", func(t *testing.T) {
		dir := writeTree(t, map[string]string{"infra/main.tf": goodRoot}, true)
		if code, out, errOut := runCheck(t, "--static", "--json", dir); code != 0 || !decodeCheck(t, out).OK {
			t.Errorf("good bundle: exit %d, %s %s; want 0 and ok", code, out, errOut)
		}
	})
	t.Run("static_good_module", func(t *testing.T) {
		dir := writeTree(t, map[string]string{"main.tf": "resource \"aws_vpc\" \"this\" {\n  cidr_block = var.cidr\n}\n\nvariable \"cidr\" {\n  type = string\n}\n"}, false)
		if code, out, errOut := runCheck(t, "--static", "--module", "--json", dir); code != 0 {
			t.Errorf("good module: exit %d, %s %s; want 0", code, out, errOut)
		}
		// The same tree as a bundle has no manifest.
		if code, _, _ := runCheck(t, "--static", "--json", dir); code != 1 {
			t.Errorf("module checked as a bundle: exit %d, want 1", code)
		}
	})
	t.Run("full_without_toolchain_fails_closed", func(t *testing.T) {
		t.Setenv("REMPART_IAC_CACHE", t.TempDir())
		dir := writeTree(t, map[string]string{"infra/main.tf": goodRoot}, true)
		code, out, _ := runCheck(t, "--json", dir)
		r := decodeCheck(t, out)
		missing := false
		for _, f := range r.Findings {
			missing = missing || f.Code == "TOOL_MISSING" && f.Severity == "critical"
		}
		if code != 1 || r.OK || !missing {
			t.Errorf("no toolchain: exit %d, ok %v, findings %+v; want 1, false, TOOL_MISSING", code, r.OK, r.Findings)
		}
	})
	t.Run("human_output", func(t *testing.T) {
		code, out, _ := runCheck(t, "--static", filepath.Join(validateTestdata, "forbidden-annotation"))
		if code != 1 || !strings.Contains(out, "FORBIDDEN_EXCEPTION") || strings.ContainsRune(out, '\x1b') {
			t.Errorf("exit %d, output %q; want 1, the codes, no escape sequence", code, out)
		}
	})
	file := filepath.Join(t.TempDir(), "main.tf")
	if err := os.WriteFile(file, []byte("locals {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{}, {"a", "b"}, {"--bogus", validateTestdata}, {"--json"}, {filepath.Join(t.TempDir(), "absent")}, {file},
	} {
		t.Run("usage_"+strings.Join(args, "_"), func(t *testing.T) {
			if code, _, errOut := runCheck(t, args...); code != 2 || errOut == "" {
				t.Errorf("check %v: exit %d, stderr %q; want 2 and a usage", args, code, errOut)
			}
		})
	}
}

// TestCheckLockEmbedded proves obligation (ir): rempart check uses the lock
// compiled into the binary; no variable names another one (T162).
func TestCheckLockEmbedded(t *testing.T) {
	t.Setenv("REMPART_IAC_LOCK", filepath.Join(t.TempDir(), "absent.json"))
	t.Setenv("REMPART_IAC_CACHE", t.TempDir())
	var stderr bytes.Buffer
	if tc := loadCheckToolchain(&stderr); tc != nil {
		_ = tc.Close()
		t.Fatal("a toolchain loaded from an empty cache")
	}
	if strings.Contains(stderr.String(), "lock unreadable") || !strings.Contains(stderr.String(), "toolchain not loaded") {
		t.Errorf("stderr %q: want the embedded lock read, the cache refused", stderr.String())
	}
}
