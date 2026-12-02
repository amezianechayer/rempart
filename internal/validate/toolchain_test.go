package validate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTofuCLIConfigMirrorOnly proves D15 and T143: the OpenTofu CLI
// configuration installs providers from the file mirror only, for the
// hashicorp namespace of registry.opentofu.org, with neither direct
// installation, network mirror, credentials nor plugin cache; a mirror path
// that is relative or that could escape the HCL string is refused.
func TestTofuCLIConfigMirrorOnly(t *testing.T) {
	got, err := TofuCLIConfig("/var/cache/rempart/mirror")
	if err != nil {
		t.Fatal(err)
	}
	want := "provider_installation {\n  filesystem_mirror {\n    path    = \"/var/cache/rempart/mirror\"\n" +
		"    include = [\"registry.opentofu.org/hashicorp/*\"]\n  }\n}\n"
	if string(got) != want {
		t.Fatalf("TofuCLIConfig =\n%s\nwant\n%s", got, want)
	}
	for _, forbidden := range []string{"direct", "network_mirror", "credentials", "plugin_cache_dir", "host ", "exclude"} {
		if strings.Contains(string(got), forbidden) {
			t.Errorf("configuration contains %q", forbidden)
		}
	}
	for _, bad := range []string{"", "relative/mirror", "/m\"irror", "/m\\irror", "/m${x}", "/m%{x}", "/m\nirror", "/a/../b"} {
		if _, err := TofuCLIConfig(bad); !errors.Is(err, ErrToolchain) {
			t.Errorf("TofuCLIConfig(%q) = %v, want ErrToolchain", bad, err)
		}
	}
}

// fixtureH1 is the dirhash Hash1 ("h1:", the hash OpenTofu records in a
// .terraform.lock.hcl) of the fixture provider zip: one member
// terraform-provider-aws_v6.72.0_x5 holding "provider". Computed outside Go
// (an independent Python implementation of dirhash.Hash1, checked against the
// h1 OpenTofu 1.13.2 writes for the real helm 3.3.0 package).
const fixtureH1 = "h1:iXZnduFQyKroXFMinTur9F2KMpPFxE9M/KjsaeZNE44="

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fixture is a lock and a cache built by hand, in the layout of
// scripts/iac-tools.sh: tools/<name>/<version>/<binary>,
// tflint-plugins/<source>/<version>/<binary>, mirror/<source>/<zip>.
type fixture struct {
	cache string
	lock  map[string]any
	bin   map[string][]byte
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	cache := t.TempDir()
	tofu := []byte("#!/bin/sh\necho tofu\n")
	plugin := []byte("#!/bin/sh\necho plugin\n")
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, err := zw.Create("terraform-provider-aws_v6.72.0_x5")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("provider")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	write := func(rel string, b []byte) {
		p := filepath.Join(cache, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o500); err != nil { //nolint:gosec // G306: a cached binary is executable by its owner.
			t.Fatal(err)
		}
	}
	write("tools/tofu/1.13.2/tofu", tofu)
	write("tools/tflint/0.66.0/tflint", tofu)
	write("tools/trivy/0.76.1/trivy", tofu)
	write("tflint-plugins/github.com/terraform-linters/tflint-ruleset-aws/0.50.0/tflint-ruleset-aws", plugin)
	write("tflint-plugins/github.com/terraform-linters/tflint-ruleset-azurerm/0.33.0/tflint-ruleset-azurerm", plugin)
	// Obligation (ir): the closed set of providers; one zip serves the three.
	write("mirror/registry.opentofu.org/hashicorp/aws/terraform-provider-aws_6.72.0_linux_amd64.zip", zbuf.Bytes())
	write("mirror/registry.opentofu.org/hashicorp/azurerm/terraform-provider-azurerm_5.13.0_linux_amd64.zip", zbuf.Bytes())
	write("mirror/registry.opentofu.org/hashicorp/helm/terraform-provider-helm_3.3.0_linux_amd64.zip", zbuf.Bytes())
	gpg := map[string]any{"kind": "gpg", "key": strings.Repeat("A", 40), "checked": "2026-11-26", "note": ""}
	lock := map[string]any{
		"lock_version": 2, "date": "2026-11-26", "min_age_days": 14, "platform": "linux_amd64",
		"hosts":   []any{"github.com", "releases.hashicorp.com", "files.pythonhosted.org"},
		"checkov": checkovSection(),
		"tools": []any{
			map[string]any{
				"name": "tofu", "kind": "tool", "version": "1.13.2", "published": "2026-10-21",
				"url":    "https://github.com/opentofu/opentofu/releases/download/v1.13.2/tofu_1.13.2_linux_amd64.zip",
				"sha256": strings.Repeat("0", 64), "archive": "zip", "binary": "tofu", "binary_sha256": hexSum(tofu), "signature": gpg,
			},
			map[string]any{
				"name": "tflint-ruleset-aws", "kind": "tflint-plugin", "plugin_source": "github.com/terraform-linters/tflint-ruleset-aws",
				"version": "0.50.0", "published": "2026-10-23",
				"url":    "https://github.com/terraform-linters/tflint-ruleset-aws/releases/download/v0.50.0/tflint-ruleset-aws_linux_amd64.zip",
				"sha256": strings.Repeat("1", 64), "archive": "zip", "binary": "tflint-ruleset-aws", "binary_sha256": hexSum(plugin), "signature": gpg,
			},
			// Obligation (ir): the closed set of tools.
			map[string]any{
				"name": "tflint", "kind": "tool", "version": "0.66.0", "published": "2026-11-08",
				"url":    "https://github.com/terraform-linters/tflint/releases/download/v0.66.0/tflint_linux_amd64.zip",
				"sha256": strings.Repeat("2", 64), "archive": "zip", "binary": "tflint", "binary_sha256": hexSum(tofu), "signature": gpg,
			},
			map[string]any{
				"name": "tflint-ruleset-azurerm", "kind": "tflint-plugin", "plugin_source": "github.com/terraform-linters/tflint-ruleset-azurerm",
				"version": "0.33.0", "published": "2026-10-25",
				"url":    "https://github.com/terraform-linters/tflint-ruleset-azurerm/releases/download/v0.33.0/tflint-ruleset-azurerm_linux_amd64.zip",
				"sha256": strings.Repeat("3", 64), "archive": "zip", "binary": "tflint-ruleset-azurerm", "binary_sha256": hexSum(plugin), "signature": gpg,
			},
			map[string]any{
				"name": "trivy", "kind": "tool", "version": "0.76.1", "published": "2026-10-21",
				"url":    "https://github.com/aquasecurity/trivy/releases/download/v0.76.1/trivy_0.76.1_Linux-64bit.tar.gz",
				"sha256": strings.Repeat("4", 64), "archive": "tar.gz", "binary": "trivy", "binary_sha256": hexSum(tofu), "signature": gpg,
			},
		},
		"providers": []any{
			map[string]any{
				"source": "registry.opentofu.org/hashicorp/aws", "version": "6.72.0", "published": "2026-11-04",
				"url":    "https://releases.hashicorp.com/terraform-provider-aws/6.72.0/terraform-provider-aws_6.72.0_linux_amd64.zip",
				"sha256": hexSum(zbuf.Bytes()), "h1": fixtureH1, "signature": gpg,
			},
			map[string]any{
				"source": "registry.opentofu.org/hashicorp/azurerm", "version": "5.13.0", "published": "2026-11-05",
				"url":    "https://releases.hashicorp.com/terraform-provider-azurerm/5.13.0/terraform-provider-azurerm_5.13.0_linux_amd64.zip",
				"sha256": hexSum(zbuf.Bytes()), "h1": fixtureH1, "signature": gpg,
			},
			map[string]any{
				"source": "registry.opentofu.org/hashicorp/helm", "version": "3.3.0", "published": "2026-09-16",
				"url":    "https://releases.hashicorp.com/terraform-provider-helm/3.3.0/terraform-provider-helm_3.3.0_linux_amd64.zip",
				"sha256": hexSum(zbuf.Bytes()), "h1": fixtureH1, "signature": gpg,
			},
		},
	}
	// Lock version 3 (ADR 0017 D5): a tag and a member per tool, z3 in the
	// closed set, unsigned with a note, in the cache like any tool.
	z3 := []byte("#!/bin/sh\necho z3\n")
	write("tools/z3/5.4.1/z3", z3)
	tls, _ := lock["tools"].([]any)
	for _, x := range tls {
		m, _ := x.(map[string]any)
		v, _ := m["version"].(string)
		m["tag"], m["member"] = "v"+v, m["binary"]
	}
	lock["tools"] = append(tls, map[string]any{
		"name": "z3", "kind": "tool", "version": "5.4.1", "published": "2026-11-10",
		"url":    "https://github.com/Z3Prover/z3/releases/download/z3-5.4.1/z3-5.4.1-x64-glibc-2.39.zip",
		"sha256": strings.Repeat("5", 64), "archive": "zip", "tag": "z3-5.4.1", "member": "z3-5.4.1-x64-glibc-2.39/bin/z3",
		"binary": "z3", "binary_sha256": hexSum(z3),
		"signature": map[string]any{"kind": "none", "key": "", "identity": "", "issuer": "", "checked": "2026-12-02", "note": "No signature published; MIT license; sums checked by a human"},
	})
	lock["lock_version"] = 3
	// ADR 0016: each wheel of the checkov section is a synthetic wheel in
	// the cache, at wheels/<file>, with its sum in the lock; the interpreter
	// is the one of a fake system root.
	_, python := fakePythonRoot(t)
	ws, _ := lock["checkov"].(map[string]any)["wheels"].([]any)
	for _, x := range ws {
		w, _ := x.(map[string]any)
		name, _ := w["name"].(string)
		version, _ := w["version"].(string)
		file, _ := w["file"].(string)
		pkg := strings.ReplaceAll(name, "-", "_")
		b := wheelSpec{name: name, version: version, members: []member{{name: pkg + "/__init__.py", body: []byte("# " + file + "\n")}}}.build(t)
		w["sha256"] = hexSum(b)
		write("wheels/"+file, b)
	}
	return fixture{cache: cache, lock: lock, bin: map[string][]byte{"tofu": tofu, "plugin": plugin, "python": python}}
}

// wheelFile is the cache path of the wheel i of the checkov section.
func wheelFile(f fixture, i int) string {
	file, _ := wheelOf(f, i)["file"].(string)
	return filepath.Join(f.cache, "wheels", file)
}

func (f fixture) json(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(f.lock)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func provider0(f fixture) map[string]any {
	providers, _ := f.lock["providers"].([]any)
	p, _ := providers[0].(map[string]any)
	return p
}

func tool0(f fixture) map[string]any {
	tools, _ := f.lock["tools"].([]any)
	t, _ := tools[0].(map[string]any)
	return t
}

// TestLoadToolchain proves D15 (T6, T143): LoadToolchain checks every binary,
// plugin and provider of the lock in the cache, and runs nothing from the
// cache itself: each tool and plugin is a private read-only copy, checked
// again, removed by Close. A changed or missing artifact, and a lock outside
// its closed form, are refused.
func TestLoadToolchain(t *testing.T) {
	f := newFixture(t)
	tc, err := LoadToolchain(f.json(t), f.cache)
	if err != nil {
		t.Fatalf("LoadToolchain: %v", err)
	}
	tofu, ok := tc.Tool("tofu")
	if !ok || tofu.Version != "1.13.2" || tofu.SHA256 != hexSum(f.bin["tofu"]) {
		t.Fatalf("Tool(tofu) = %+v, %v", tofu, ok)
	}
	if strings.HasPrefix(tofu.Path, f.cache) || !filepath.IsAbs(tofu.Path) {
		t.Errorf("tofu runs from %q: want a private copy outside the cache", tofu.Path)
	}
	info, err := os.Stat(tofu.Path)
	if err != nil || info.Mode().Perm()&0o222 != 0 {
		t.Errorf("private copy %q: %v, mode %v; want read-only", tofu.Path, err, info.Mode())
	}
	if b, err := os.ReadFile(tofu.Path); err != nil || hexSum(b) != tofu.SHA256 {
		t.Errorf("private copy differs from the locked binary: %v", err)
	}
	plugin := filepath.Join(tc.PluginDir(), "github.com/terraform-linters/tflint-ruleset-aws/0.50.0/tflint-ruleset-aws")
	if b, err := os.ReadFile(plugin); err != nil || !bytes.Equal(b, f.bin["plugin"]) || strings.HasPrefix(tc.PluginDir(), f.cache) { //nolint:gosec // G304: test path.
		t.Errorf("plugin copy %q: %v", plugin, err)
	}
	// T156: OpenTofu reads a private mirror holding exactly the locked zips,
	// copied and checked, never the mirror of the cache.
	if strings.HasPrefix(tc.MirrorDir(), f.cache) || !filepath.IsAbs(tc.MirrorDir()) {
		t.Errorf("MirrorDir = %q: want a private copy outside the cache", tc.MirrorDir())
	}
	var mirrored []string
	if err := filepath.WalkDir(tc.MirrorDir(), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(tc.MirrorDir(), p)
		mirrored = append(mirrored, filepath.ToSlash(rel))
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o222 != 0 {
			t.Errorf("private mirror entry %q: %v, want a read-only regular file", rel, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"registry.opentofu.org/hashicorp/aws/terraform-provider-aws_6.72.0_linux_amd64.zip",
		"registry.opentofu.org/hashicorp/azurerm/terraform-provider-azurerm_5.13.0_linux_amd64.zip",
		"registry.opentofu.org/hashicorp/helm/terraform-provider-helm_3.3.0_linux_amd64.zip",
	}; !slices.Equal(mirrored, want) {
		t.Errorf("private mirror holds %q, want exactly %q", mirrored, want)
	}
	// Obligation (ir): the closed set of tools, and the lock identified by
	// its sum in every report.
	for _, name := range []string{"tofu", "tflint", "trivy", "checkov"} {
		if _, ok := tc.Tool(name); !ok {
			t.Errorf("Tool(%s) missing", name)
		}
	}
	if _, ok := tc.Tool("evil"); ok {
		t.Error("Tool(evil) found: not in the lock")
	}
	if info := tc.Info(); info == nil || info.LockSHA256 != hexSum(f.json(t)) || info.PythonMinor != "3.11" || info.PythonSHA256 != hexSum(f.bin["python"]) {
		t.Errorf("Info = %+v, want the sum of the lock, the minor 3.11 and the sum of the interpreter (obligations (ir), (jb))", info)
	}
	// ADR 0016 D3, D5, D6: Checkov is the copy of the interpreter, its
	// pyvenv.cfg and the site-packages of the wheels of the first minor of
	// the host, all in the private copy, read-only.
	checkov, ok := tc.Tool("checkov")
	ckDir := filepath.Join(tc.private, "checkov")
	if !ok || checkov.Version != "3.4.5" || checkov.Path != filepath.Join(ckDir, "bin", "python3") || checkov.SHA256 != hexSum(f.bin["python"]) {
		t.Fatalf("Tool(checkov) = %+v, %v; want the private copy of the interpreter", checkov, ok)
	}
	if b, err := os.ReadFile(filepath.Join(ckDir, "pyvenv.cfg")); err != nil || !strings.Contains(string(b), "version = 3.11\n") { //nolint:gosec // G304: test path.
		t.Errorf("pyvenv.cfg = %q, %v; want the minor 3.11", b, err)
	}
	site := filepath.Join(ckDir, "lib", "python3.11", "site-packages")
	var installed []string
	if err := filepath.WalkDir(site, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o222 != 0 {
			t.Errorf("%s mode %v: want read-only", p, info.Mode())
		}
		if !d.IsDir() && strings.HasSuffix(p, "__init__.py") {
			rel, _ := filepath.Rel(site, p)
			installed = append(installed, filepath.ToSlash(rel))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(installed)
	if want := []string{"checkov/__init__.py", "pyyaml/__init__.py", "rpds_py/__init__.py", "six/__init__.py"}; !slices.Equal(installed, want) {
		t.Errorf("site-packages holds %q, want the wheels of 3.11 %q", installed, want)
	}
	if b, err := os.ReadFile(filepath.Join(site, "pyyaml", "__init__.py")); err != nil || !strings.Contains(string(b), "cp311") { //nolint:gosec // G304: test path.
		t.Errorf("pyyaml of 3.11 = %q, %v; want the native wheel of 3.11", b, err)
	}
	// Obligation (hr), ADR 0015 D11: the paths the environment of a tool
	// names come from the toolchain, under its one read-only root.
	tokens := tc.ReadOnlyRoots()
	if len(tokens) != 1 {
		t.Fatalf("ReadOnlyRoots = %v, want the one private directory", tokens)
	}
	roots := []string{tokens[0].Path()}
	if !filepath.IsAbs(roots[0]) || strings.HasPrefix(roots[0], f.cache) || !strings.HasPrefix(filepath.Base(roots[0]), "rempart-private-") {
		t.Fatalf("ReadOnlyRoots = %q, want the one private directory, a PrivateDir (obligation (ig))", roots)
	}
	for _, p := range []string{tofu.Path, tc.MirrorDir(), tc.PluginDir()} {
		if !strings.HasPrefix(p, roots[0]+string(filepath.Separator)) {
			t.Errorf("%q outside the read-only root %q", p, roots[0])
		}
	}
	env := tc.TofuEnv()
	vars := map[string]string{}
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		vars[k] = v
	}
	if len(env) != 3 || vars["CHECKPOINT_DISABLE"] != "1" || vars["TF_IN_AUTOMATION"] != "1" ||
		!strings.HasPrefix(vars["TF_CLI_CONFIG_FILE"], roots[0]+string(filepath.Separator)) {
		t.Fatalf("TofuEnv = %q, want the CLI configuration of the private root and the two switches", env)
	}
	cfgInfo, err := os.Stat(vars["TF_CLI_CONFIG_FILE"])
	if err != nil || cfgInfo.Mode().Perm()&0o222 != 0 {
		t.Errorf("CLI configuration %q: %v, want a read-only file", vars["TF_CLI_CONFIG_FILE"], err)
	}
	wantCfg, err := TofuCLIConfig(tc.MirrorDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(vars["TF_CLI_CONFIG_FILE"]); err != nil || !bytes.Equal(got, wantCfg) {
		t.Errorf("CLI configuration content: %v\n%s\nwant\n%s", err, got, wantCfg)
	}
	if got := tc.TFLintEnv(); !slices.Equal(got, []string{"TFLINT_PLUGIN_DIR=" + tc.PluginDir()}) {
		t.Errorf("TFLintEnv = %q", got)
	}
	private := filepath.Dir(tofu.Path)
	if err := tc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(private); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("private copies still present after Close: %v", err)
	}

	tamper := func(rel string) func(t *testing.T, f fixture) {
		return func(t *testing.T, f fixture) {
			p := filepath.Join(f.cache, filepath.FromSlash(rel))
			if err := os.Chmod(p, 0o700); err != nil { //nolint:gosec // G302: the fake cached binary stays executable by its owner.
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("tampered"), 0o700); err != nil { //nolint:gosec // G306: test fake.
				t.Fatal(err)
			}
		}
	}
	remove := func(rel string) func(t *testing.T, f fixture) {
		return func(t *testing.T, f fixture) {
			if err := os.Remove(filepath.Join(f.cache, filepath.FromSlash(rel))); err != nil {
				t.Fatal(err)
			}
		}
	}
	set := func(key string, v any) func(t *testing.T, f fixture) {
		return func(_ *testing.T, f fixture) { tool0(f)[key] = v }
	}
	setTool := func(name, key string, v any) func(t *testing.T, f fixture) {
		return func(_ *testing.T, f fixture) {
			tools, _ := f.lock["tools"].([]any)
			for _, x := range tools {
				if m, _ := x.(map[string]any); m["name"] == name {
					m[key] = v
				}
			}
		}
	}
	setProvider := func(key string, v any) func(t *testing.T, f fixture) {
		return func(_ *testing.T, f fixture) { provider0(f)[key] = v }
	}
	plant := func(rel string) func(t *testing.T, f fixture) {
		return func(t *testing.T, f fixture) {
			p := filepath.Join(f.cache, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("#!/bin/sh\necho planted\n"), 0o700); err != nil { //nolint:gosec // G306: a planted fake provider.
				t.Fatal(err)
			}
		}
	}
	refused := map[string]func(t *testing.T, f fixture){
		"binary_tampered":   tamper("tools/tofu/1.13.2/tofu"),
		"plugin_tampered":   tamper("tflint-plugins/github.com/terraform-linters/tflint-ruleset-aws/0.50.0/tflint-ruleset-aws"),
		"provider_tampered": tamper("mirror/registry.opentofu.org/hashicorp/aws/terraform-provider-aws_6.72.0_linux_amd64.zip"),
		"binary_missing":    remove("tools/tofu/1.13.2/tofu"),
		"provider_missing":  remove("mirror/registry.opentofu.org/hashicorp/aws/terraform-provider-aws_6.72.0_linux_amd64.zip"),
		"unknown_field":     set("extra", "x"),
		"http_url":          set("url", "http://github.com/opentofu/opentofu/releases/download/v1.13.2/tofu_1.13.2_linux_amd64.zip"),
		"host_not_listed":   set("url", "https://example.com/tofu.zip"),
		"loose_version":     set("version", "1.13"),
		"upper_hash":        set("binary_sha256", strings.ToUpper(hexSum(f.bin["tofu"]))),
		"binary_with_slash": set("binary", "../tofu"),
		"name_with_dots":    set("name", "../tofu"),
		"unknown_kind":      set("kind", "script"),
		"unknown_archive":   set("archive", "rar"),
		"duplicate_tool": func(_ *testing.T, f fixture) {
			tools, _ := f.lock["tools"].([]any)
			f.lock["tools"] = append(tools, tools[0])
		},
		"other_platform": func(_ *testing.T, f fixture) { f.lock["platform"] = "darwin_arm64" },
		// T156: an entry of the mirror that the lock does not name.
		"planted_unpacked_package": plant("mirror/registry.opentofu.org/hashicorp/aws/6.72.0/linux_amd64/terraform-provider-aws_v6.72.0_x5"),
		"planted_other_version":    plant("mirror/registry.opentofu.org/hashicorp/aws/terraform-provider-aws_6.73.0_linux_amd64.zip"),
		"planted_other_provider":   plant("mirror/registry.opentofu.org/hashicorp/evil/terraform-provider-evil_1.0.0_linux_amd64.zip"),
		"planted_mirror_link": func(t *testing.T, f fixture) {
			if err := os.Symlink("/tmp", filepath.Join(f.cache, "mirror", "registry.opentofu.org", "hashicorp", "link")); err != nil {
				t.Fatal(err)
			}
		},
		// T156: the h1 of the lock is the one of the checked zip.
		"provider_h1_mismatch":  setProvider("h1", "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
		"provider_h1_missing":   func(_ *testing.T, f fixture) { delete(provider0(f), "h1") },
		"provider_h1_malformed": setProvider("h1", "zh:"+strings.Repeat("0", 64)),
		// Repository of each tool frozen (owner and name on github.com).
		"tool_other_repository": set("url", "https://github.com/evil/opentofu/releases/download/v1.13.2/tofu_1.13.2_linux_amd64.zip"),
		// Obligation (hl): the exact form of a release asset, one file name
		// after the version, nothing that a client would normalize.
		"tool_url_dot_segments": set("url", "https://github.com/opentofu/opentofu/releases/download/v1.13.2/../../../../evil/fork/releases/download/v9/tofu.zip"),
		"tool_url_dot":          set("url", "https://github.com/opentofu/opentofu/releases/download/v1.13.2/./tofu_1.13.2_linux_amd64.zip"),
		"tool_url_encoded":      set("url", "https://github.com/opentofu/opentofu/releases/download/v1.13.2/%2e%2e/tofu.zip"),
		"tool_url_double_slash": set("url", "https://github.com/opentofu/opentofu/releases/download/v1.13.2//tofu_1.13.2_linux_amd64.zip"),
		"tool_url_subdirectory": set("url", "https://github.com/opentofu/opentofu/releases/download/v1.13.2/sub/tofu_1.13.2_linux_amd64.zip"),
		"tool_unknown_name":     set("name", "evil"),
		"lock_version_2":        func(_ *testing.T, f fixture) { f.lock["lock_version"] = 2 },
		// ADR 0017 D5: tag, member, unsigned release for z3 only.
		"tool_tag_other":      set("tag", "v9.9.9"),
		"tool_member_other":   set("member", "../tofu"),
		"unsigned_outside_z3": set("signature", map[string]any{"kind": "none", "key": "", "identity": "", "issuer": "", "checked": "2026-12-02", "note": "MIT"}),
		"z3_tag_v":            setTool("z3", "tag", "v5.4.1"),
		"z3_member_traversal": setTool("z3", "member", "z3-5.4.1-x64-glibc-2.39/bin/../../../z3"),
		"z3_unsigned_no_note": setTool("z3", "signature", map[string]any{"kind": "none", "key": "", "identity": "", "issuer": "", "checked": "2026-12-02", "note": ""}),
		"z3_other_repository": setTool("z3", "url", "https://github.com/evil/z3/releases/download/z3-5.4.1/z3-5.4.1-x64-glibc-2.39.zip"),
		// Obligation (ir): the closed set of tools and providers, nothing less.
		"tool_set_incomplete": func(_ *testing.T, f fixture) {
			tools, _ := f.lock["tools"].([]any)
			f.lock["tools"] = tools[:len(tools)-1] // trivy removed
		},
		"provider_set_incomplete": func(_ *testing.T, f fixture) {
			providers, _ := f.lock["providers"].([]any)
			f.lock["providers"] = providers[:2] // helm removed
		},
		// ADR 0016: a wheel missing or changed in the cache, a wheel its
		// RECORD contradicts, no interpreter of a locked minor.
		"wheel_missing": func(t *testing.T, f fixture) {
			if err := os.Remove(wheelFile(f, 4)); err != nil {
				t.Fatal(err)
			}
		},
		"wheel_modified": func(t *testing.T, f fixture) {
			if err := os.Chmod(wheelFile(f, 0), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(wheelFile(f, 0), []byte("evil"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"wheel_record_mismatch": func(t *testing.T, f fixture) {
			w := wheelSpec{name: "six", version: "1.17.0", members: []member{{name: "six/__init__.py", body: []byte("x\n")}}}
			w.skipRecord = []string{"six/__init__.py"}
			w.extraRecord = []string{recordLine(member{name: "six/__init__.py", body: []byte("y\n")})}
			b := w.build(t)
			if err := os.Chmod(wheelFile(f, 4), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(wheelFile(f, 4), b, 0o600); err != nil {
				t.Fatal(err)
			}
			wheelOf(f, 4)["sha256"] = hexSum(b)
		},
		"python_absent": func(t *testing.T, _ fixture) { pythonRoot = t.TempDir() },
	}
	for name, mutate := range refused {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(t, f)
			tc, err := LoadToolchain(f.json(t), f.cache)
			if !errors.Is(err, ErrToolchain) {
				if tc != nil {
					_ = tc.Close()
				}
				t.Fatalf("LoadToolchain = %v, want ErrToolchain", err)
			}
		})
	}
	// Obligation (hi): a cache a third party can write is refused.
	t.Run("shared_cache", func(t *testing.T) {
		f := newFixture(t)
		if err := os.Chmod(f.cache, 0o777); err != nil { //nolint:gosec // G302: test cache made writable by all on purpose.
			t.Fatal(err)
		}
		if _, err := LoadToolchain(f.json(t), f.cache); !errors.Is(err, ErrToolchain) {
			t.Fatalf("LoadToolchain on a cache writable by others = %v, want ErrToolchain", err)
		}
	})
	t.Run("relative_cache", func(t *testing.T) {
		f := newFixture(t)
		if _, err := LoadToolchain(f.json(t), "relative/cache"); !errors.Is(err, ErrToolchain) {
			t.Fatalf("LoadToolchain = %v, want ErrToolchain", err)
		}
	})
	t.Run("trailing_data", func(t *testing.T) {
		f := newFixture(t)
		if _, err := LoadToolchain(append(f.json(t), []byte(" {}")...), f.cache); !errors.Is(err, ErrToolchain) {
			t.Fatalf("LoadToolchain = %v, want ErrToolchain", err)
		}
	})
}

// TestProviderLockFile proves D15 against T156: the .terraform.lock.hcl of a
// root is rendered from the lock, with the h1 hash of the package (which
// OpenTofu checks against an unpacked package of the mirror) and the zh hash
// of the zip; init then runs with -lockfile=readonly. A source the lock does
// not name, no source, or a repeated source is refused.
func TestProviderLockFile(t *testing.T) {
	f := newFixture(t)
	tc, err := LoadToolchain(f.json(t), f.cache)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tc.Close() })
	got, err := tc.ProviderLockFile("registry.opentofu.org/hashicorp/aws")
	if err != nil {
		t.Fatal(err)
	}
	want := "# Rendered by Rempart from scripts/iac-tools.lock.json (ADR 0014 D15): never edited, never written by tofu.\n\n" +
		"provider \"registry.opentofu.org/hashicorp/aws\" {\n" +
		"  version     = \"6.72.0\"\n" +
		"  constraints = \"6.72.0\"\n" +
		"  hashes = [\n" +
		"    \"" + fixtureH1 + "\",\n" +
		"    \"zh:" + hexSum(mustZip(t, f)) + "\",\n" +
		"  ]\n" +
		"}\n"
	if string(got) != want {
		t.Fatalf("ProviderLockFile =\n%s\nwant\n%s", got, want)
	}
	for name, sources := range map[string][]string{
		"none":     nil,
		"unknown":  {"registry.opentofu.org/hashicorp/google"},
		"repeated": {"registry.opentofu.org/hashicorp/aws", "registry.opentofu.org/hashicorp/aws"},
		"injected": {"registry.opentofu.org/hashicorp/aws\" {}\nprovider \"x"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := tc.ProviderLockFile(sources...); !errors.Is(err, ErrToolchain) {
				t.Fatalf("ProviderLockFile(%q) = %v, want ErrToolchain", sources, err)
			}
		})
	}
}

// mustZip reads the fixture provider zip of the cache.
func mustZip(t *testing.T, f fixture) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.cache, "mirror", "registry.opentofu.org", "hashicorp", "aws", "terraform-provider-aws_6.72.0_linux_amd64.zip"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
