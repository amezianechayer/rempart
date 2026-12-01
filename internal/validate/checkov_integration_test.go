//go:build integration

package validate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// ADR 0016, verification 9: Checkov of the lock, loaded by LoadToolchain from
// the cache of scripts/iac-tools.sh, run under full isolation.

// checkovSite is the site-packages of the private copy and its minor.
func checkovSite(t *testing.T, tc *Toolchain) (string, string) {
	t.Helper()
	dir := filepath.Join(tc.private, "checkov", "lib")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "python3.") {
		t.Fatalf("lib of the private copy: %v, %v; want one python3.<m>", entries, err)
	}
	return filepath.Join(dir, entries[0].Name(), "site-packages"), strings.TrimPrefix(entries[0].Name(), "python")
}

// TestCheckovSysPathClosed proves D3 and D6 of ADR 0016 under isolation: the
// interpreter is isolated (-I), writes no bytecode (-B), and its sys.path is
// exactly the standard library of the host and the private site-packages.
func TestCheckovSysPathClosed(t *testing.T) {
	tc := loadRepoToolchain(t)
	tool, ok := tc.Tool("checkov")
	if !ok {
		t.Fatal("Tool(checkov) missing from the toolchain of the repository")
	}
	site, minor := checkovSite(t, tc)
	ws, err := toolexec.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.Close() }()
	res, err := toolexec.Run(context.Background(), toolexec.Spec{
		Tool: tool, Workspace: ws, ReadOnly: tc.ReadOnlyRoots(), Timeout: time.Minute, MaxStdout: 1 << 20, MaxStderr: 1 << 20,
		Args: []string{"-I", "-B", "-c", "import sys, os, json, checkov; print(json.dumps({'path': sys.path, 'isolated': sys.flags.isolated, 'bytecode': sys.flags.dont_write_bytecode, 'checkov': checkov.__file__, 'home': sorted(os.listdir(os.path.expanduser('~')))}))"},
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("python under isolation: %v, exit %d, stderr %s", err, res.ExitCode, res.Stderr)
	}
	var got struct {
		Path     []string
		Isolated int
		Bytecode int
		Checkov  string
		Home     []string
	}
	if err := json.Unmarshal(res.Stdout, &got); err != nil {
		t.Fatalf("output %q: %v", res.Stdout, err)
	}
	nodot := strings.ReplaceAll(minor, ".", "")
	want := []string{"/usr/lib/python" + nodot + ".zip", "/usr/lib/python" + minor, "/usr/lib/python" + minor + "/lib-dynload", site}
	if !slices.Equal(got.Path, want) {
		t.Errorf("sys.path = %q, want exactly %q", got.Path, want)
	}
	if got.Isolated != 1 || got.Bytecode != 1 {
		t.Errorf("flags isolated %d, dont_write_bytecode %d; want 1 and 1", got.Isolated, got.Bytecode)
	}
	// Review of M3-T03c: Checkov reads a .checkov.yaml of HOME; the HOME
	// of the tool is empty.
	if len(got.Home) != 0 {
		t.Errorf("HOME of the tool holds %q, want nothing", got.Home)
	}
	if !strings.HasPrefix(got.Checkov, site+"/") {
		t.Errorf("checkov imported from %q, want the private site-packages", got.Checkov)
	}
	_ = filepath.WalkDir(filepath.Join(tc.private, "checkov"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Name() == "__pycache__" {
			t.Errorf("bytecode written in the private copy: %s", p)
		}
		return nil
	})
}

// fileSums is the SHA-256 of every regular file under dir, by relative path,
// but the excluded ones.
func fileSums(t *testing.T, dir string, excluded func(rel string) bool) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if excluded(rel) {
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a file of the test trees.
		if err != nil {
			return err
		}
		s := sha256.Sum256(b)
		out[rel] = hex.EncodeToString(s[:])
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCheckovInstallMatchesPip proves D5 of ADR 0016 against pip: the tree
// LoadToolchain extracts is the one pip install --no-deps --no-compile
// produces from the same wheels, but the files pip writes of its own
// (INSTALLER, REQUESTED, direct_url.json, RECORD), its bin/ and the data
// scheme (share/), never extracted (task 0).
func TestCheckovInstallMatchesPip(t *testing.T) {
	tc := loadRepoToolchain(t)
	site, minor := checkovSite(t, tc)
	lock, err := os.ReadFile("../../scripts/iac-tools.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	lf, err := parseLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	cache := os.Getenv("REMPART_IAC_CACHE")
	if cache == "" {
		home, _ := os.UserHomeDir()
		cache = filepath.Join(home, ".cache", "rempart", "iac-tools")
	}
	var wheels []string
	for _, w := range lf.Checkov.Wheels {
		if slices.Contains(w.Minors, minor) {
			wheels = append(wheels, filepath.Join(cache, "wheels", w.File))
		}
	}
	target := t.TempDir()
	args := append([]string{"-I", "-m", "pip", "install", "--no-deps", "--no-compile", "--no-index", "--disable-pip-version-check", "--target", target}, wheels...)
	cmd := exec.CommandContext(context.Background(), "/usr/bin/python"+minor, args...) //nolint:gosec // G204: the interpreter of the host, wheels of the lock.
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("pip install unavailable for python%s: %v\n%s", minor, err, out)
	}
	excluded := func(rel string) bool {
		base := filepath.Base(rel)
		return strings.HasPrefix(rel, "bin/") || strings.HasPrefix(rel, "share/") ||
			(strings.Contains(rel, ".dist-info/") && (base == "INSTALLER" || base == "REQUESTED" || base == "direct_url.json" || base == "RECORD"))
	}
	ours, pips := fileSums(t, site, excluded), fileSums(t, target, excluded)
	if len(ours) == 0 {
		t.Fatal("empty site-packages")
	}
	for rel, sum := range pips {
		if ours[rel] != sum {
			t.Errorf("%s: extracted %q, pip %q", rel, ours[rel], sum)
		}
	}
	for rel := range ours {
		if _, ok := pips[rel]; !ok {
			t.Errorf("%s extracted, absent from the pip install", rel)
		}
	}
}

// TestChainOnFixtures proves D7 of ADR 0016 on the real Checkov, through
// the chain: a root with failed checks gives exit 1 and normalized findings;
// a root without gives exit 0, its resources analysed.
func TestChainOnFixtures(t *testing.T) {
	tc := loadRepoToolchain(t)
	const provider = "terraform {\n  required_version = \"1.13.2\"\n  required_providers {\n    aws = {\n      source  = \"hashicorp/aws\"\n      version = \"6.72.0\"\n    }\n  }\n}\n\nprovider \"aws\" {\n  region = \"eu-west-3\"\n}\n"
	cases := map[string]struct {
		main     string
		status   vdomain.StageStatus
		findings bool
	}{
		"failing": {main: provider + "\nresource \"aws_s3_bucket\" \"b\" {\n  bucket = \"rempart-fixture\"\n}\n", status: vdomain.StatusFindings, findings: true},
		"clean":   {main: provider + "\nresource \"aws_iam_group\" \"g\" {\n  name = \"rempart-fixture\"\n}\n", status: vdomain.StatusOK},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// One root, no module: the findings are those of main.tf alone.
			bundle := bundleFS(map[string]string{"README.md": "# Bundle\n", "infra/main.tf": c.main})
			r, err := Run(context.Background(), tc, bundle, Options{Mode: ModeBundle, Timeout: 10 * time.Minute, MaxOutputBytes: 32 << 20})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			got := map[vdomain.Stage]vdomain.StageStatus{}
			for _, s := range r.Stages {
				got[s.Stage] = s.Status
			}
			if got[vdomain.StageCheckov] != c.status {
				t.Fatalf("stage checkov %q, want %q (stages %+v, findings %+v)", got[vdomain.StageCheckov], c.status, r.Stages, r.Findings)
			}
			n := 0
			for _, f := range r.Findings {
				if f.Source == "checkov" {
					n++
					if !strings.HasPrefix(f.Code, "CKV") || f.File == "" {
						t.Errorf("finding %+v: want a CKV code and a file", f)
					}
				}
			}
			if (n > 0) != c.findings {
				t.Errorf("%d Checkov findings, want some: %v", n, c.findings)
			}
		})
	}
}
