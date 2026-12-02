package validate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// ErrToolchain: the lock or the cache of the IaC toolchain is refused (ADR
// 0014 D15). Fixed messages: never a value read from the lock or the cache.
var ErrToolchain = errors.New("validate: invalid toolchain")

func toolchainErr(reason string) error { return fmt.Errorf("%w: %s", ErrToolchain, reason) }

// Layout of the cache, shared with scripts/iac-tools.sh.
const (
	cacheTools   = "tools"          // tools/<name>/<version>/<binary>
	cachePlugins = "tflint-plugins" // tflint-plugins/<plugin_source>/<version>/<binary>
	cacheMirror  = "mirror"         // mirror/<source>/terraform-provider-<type>_<version>_linux_amd64.zip
)

type lockSignature struct {
	Kind     string `json:"kind"`
	Key      string `json:"key"`
	Identity string `json:"identity"`
	Issuer   string `json:"issuer"`
	Checked  string `json:"checked"`
	Note     string `json:"note"`
}

type lockTool struct {
	Name         string        `json:"name"`
	Kind         string        `json:"kind"`
	PluginSource string        `json:"plugin_source,omitempty"`
	Version      string        `json:"version"`
	Published    string        `json:"published"`
	URL          string        `json:"url"`
	SHA256       string        `json:"sha256"`
	Archive      string        `json:"archive"`
	Tag          string        `json:"tag"`    // release tag (ADR 0017 D5): v<version>, z3-<version> for z3
	Member       string        `json:"member"` // path of the binary in the archive
	Binary       string        `json:"binary"`
	BinarySHA256 string        `json:"binary_sha256"`
	Signature    lockSignature `json:"signature"`
}

type lockProvider struct {
	Source    string        `json:"source"`
	Version   string        `json:"version"`
	Published string        `json:"published"`
	URL       string        `json:"url"`
	SHA256    string        `json:"sha256"`
	H1        string        `json:"h1"`
	Signature lockSignature `json:"signature"`
}

type lockFile struct {
	LockVersion int            `json:"lock_version"`
	Date        string         `json:"date"`
	MinAgeDays  int            `json:"min_age_days"`
	Platform    string         `json:"platform"`
	Hosts       []string       `json:"hosts"`
	Tools       []lockTool     `json:"tools"`
	Providers   []lockProvider `json:"providers"`
	Checkov     lockCheckov    `json:"checkov"`
}

var (
	semverRe    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	toolNameRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	pluginSrcRe = regexp.MustCompile(`^github\.com/terraform-linters/tflint-ruleset-[a-z0-9]+$`)
	providerRe  = regexp.MustCompile(`^registry\.opentofu\.org/hashicorp/([a-z0-9-]+)$`)
	h1Re        = regexp.MustCompile(`^h1:[A-Za-z0-9+/]{43}=$`)
	// assetRe is the file name of a release asset (obligation (hl)): one path
	// segment, never . or .., no escape, nothing a client would normalize.
	assetRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	lockHosts = []string{"github.com", "releases.hashicorp.com", pypiHost}
	// toolRepos freezes the github.com repository of each tool: a tool of
	// another owner under the same name, or an unknown tool, is refused.
	toolRepos = map[string]string{
		"tofu":                   "opentofu/opentofu",
		"tflint":                 "terraform-linters/tflint",
		"tflint-ruleset-aws":     "terraform-linters/tflint-ruleset-aws",
		"tflint-ruleset-azurerm": "terraform-linters/tflint-ruleset-azurerm",
		"trivy":                  "aquasecurity/trivy",
		"z3":                     "Z3Prover/z3",
	}
)

// Toolchain is the toolchain of the lock, checked in the cache: every tool,
// tflint plugin and provider archive is a private read-only copy, hashed as
// it is copied (D15: no window between the check and the use of a file a
// third party can change). OpenTofu reads the private mirror, which holds the
// locked zips and nothing else (T156).
type Toolchain struct {
	tools     map[string]toolexec.Tool
	providers map[string]lockProvider
	private   string
	dir       toolexec.PrivateDir // the token of private (obligation (ig))
	// lockSHA256 and pythonMinor identify the toolchain in every report
	// (obligations (ir), (jb)).
	lockSHA256, pythonMinor string
}

// Info identifies the toolchain for a report, nil without a toolchain.
func (tc *Toolchain) Info() *vdomain.ToolchainInfo {
	if tc == nil {
		return nil
	}
	info := &vdomain.ToolchainInfo{LockSHA256: tc.lockSHA256, PythonMinor: tc.pythonMinor}
	if t, ok := tc.tools["checkov"]; ok {
		info.PythonSHA256 = t.SHA256
	}
	return info
}

// closedTools and closedProviders are the closed set of the lock
// (obligation (ir)): no less, no more.
var (
	closedTools = []string{"tflint", "tflint-ruleset-aws", "tflint-ruleset-azurerm", "tofu", "trivy", "z3"}
	// unsignedTools publish no signature: admitted with a note, their sums
	// checked by a human (ADR 0017 D5 and Q5, H-tools-lock).
	unsignedTools   = []string{"z3"}
	z3MemberRe      = regexp.MustCompile(`^z3-([0-9]+\.[0-9]+\.[0-9]+)-x64-glibc-2\.[0-9]{2}/bin/z3$`)
	closedProviders = []string{"registry.opentofu.org/hashicorp/aws", "registry.opentofu.org/hashicorp/azurerm", "registry.opentofu.org/hashicorp/helm"}
)

func parseLock(lock []byte) (lockFile, error) {
	var lf lockFile
	dec := json.NewDecoder(bytes.NewReader(lock))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lf); err != nil {
		return lockFile{}, toolchainErr("lock decoding")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return lockFile{}, toolchainErr("data after the lock")
	}
	if lf.LockVersion != 3 || lf.Platform != "linux_amd64" {
		return lockFile{}, toolchainErr("lock version or platform")
	}
	for _, h := range lf.Hosts {
		if !slices.Contains(lockHosts, h) {
			return lockFile{}, toolchainErr("lock host")
		}
	}
	httpsOn := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && u.Scheme == "https" && slices.Contains(lf.Hosts, u.Host) && u.User == nil && u.RawQuery == "" && u.Fragment == ""
	}
	seen := map[string]bool{}
	for _, t := range lf.Tools {
		switch {
		case !toolNameRe.MatchString(t.Name) || seen[t.Name]:
			return lockFile{}, toolchainErr("tool name")
		case t.Kind != "tool" && t.Kind != "tflint-plugin":
			return lockFile{}, toolchainErr("tool kind")
		case (t.Kind == "tflint-plugin") != (t.PluginSource != ""),
			t.PluginSource != "" && (!pluginSrcRe.MatchString(t.PluginSource) || !strings.HasSuffix(t.PluginSource, "/"+t.Name)):
			return lockFile{}, toolchainErr("plugin source")
		case !semverRe.MatchString(t.Version) || !httpsOn(t.URL):
			return lockFile{}, toolchainErr("tool version or url")
		case t.Tag != toolTag(t.Name, t.Version):
			return lockFile{}, toolchainErr("tool tag")
		case toolRepos[t.Name] == "" || !releaseAsset(t.URL, toolRepos[t.Name], t.Tag):
			return lockFile{}, toolchainErr("tool repository")
		case !memberOK(t):
			return lockFile{}, toolchainErr("tool member")
		case !signatureOK(t):
			return lockFile{}, toolchainErr("tool signature")
		case !sha256Re.MatchString(t.SHA256) || !sha256Re.MatchString(t.BinarySHA256):
			return lockFile{}, toolchainErr("tool hash")
		case t.Archive != "zip" && t.Archive != "tar.gz":
			return lockFile{}, toolchainErr("tool archive")
		case !toolNameRe.MatchString(t.Binary):
			return lockFile{}, toolchainErr("tool binary")
		}
		seen[t.Name] = true
	}
	seenP := map[string]bool{}
	for _, p := range lf.Providers {
		m := providerRe.FindStringSubmatch(p.Source)
		if m == nil || seenP[p.Source] || !semverRe.MatchString(p.Version) || !sha256Re.MatchString(p.SHA256) || !h1Re.MatchString(p.H1) {
			return lockFile{}, toolchainErr("provider")
		}
		if p.URL != "https://releases.hashicorp.com/terraform-provider-"+m[1]+"/"+p.Version+"/"+providerZip(m[1], p.Version) || !httpsOn(p.URL) {
			return lockFile{}, toolchainErr("provider url")
		}
		seenP[p.Source] = true
	}
	if err := checkCheckov(lf.Checkov, lf.Hosts, lf.Date, lf.MinAgeDays); err != nil {
		return lockFile{}, err
	}
	if !slices.Equal(slices.Sorted(maps.Keys(seen)), closedTools) || !slices.Equal(slices.Sorted(maps.Keys(seenP)), closedProviders) {
		return lockFile{}, toolchainErr("tools or providers outside the closed set")
	}
	return lf, nil
}

// releaseAsset reports whether raw is exactly a release asset of repo at
// tag: https://github.com/<repo>/releases/download/<tag>/<file>.
func releaseAsset(raw, repo, tag string) bool {
	asset, ok := strings.CutPrefix(raw, "https://github.com/"+repo+"/releases/download/"+tag+"/")
	return ok && assetRe.MatchString(asset)
}

// toolTag is the release tag of a tool: v<version>, z3-<version> for z3.
func toolTag(name, version string) string {
	if name == "z3" {
		return "z3-" + version
	}
	return "v" + version
}

// memberOK: the member is the binary itself, or for z3 the binary of its x64
// glibc directory at the version of the lock; never a path out of the
// archive.
func memberOK(t lockTool) bool {
	if t.Name == "z3" {
		m := z3MemberRe.FindStringSubmatch(t.Member)
		return m != nil && m[1] == t.Version && t.Binary == "z3"
	}
	return t.Member == t.Binary
}

// signatureOK: gpg with a key, cosign keyless with an identity and the GitHub
// issuer, or none for an unsigned tool with a note naming its license.
func signatureOK(t lockTool) bool {
	s := t.Signature
	switch s.Kind {
	case "gpg":
		return s.Key != "" && s.Identity == "" && s.Issuer == ""
	case "cosign-keyless":
		return s.Key == "" && s.Identity != "" && s.Issuer == "https://token.actions.githubusercontent.com"
	case "none":
		return slices.Contains(unsignedTools, t.Name) && s.Key == "" && s.Identity == "" && s.Issuer == "" && strings.Contains(s.Note, "MIT")
	}
	return false
}

func providerZip(typ, version string) string {
	return "terraform-provider-" + typ + "_" + version + "_linux_amd64.zip"
}

// ownedPrivate reports whether info is owned by the effective user and
// writable by no one else.
func ownedPrivate(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && info.Mode().Perm()&0o022 == 0
}

// copyChecked copies the regular file src to dst (created, 0700), hashing
// what it copies, and gives dst the read-only mode when the hash is want.
func copyChecked(src, dst, want string, mode os.FileMode) error {
	info, err := os.Lstat(src) //nolint:gosec // G703: a path of the cache layout, built from names the lock grammar admits.
	if err != nil || !info.Mode().IsRegular() {
		return toolchainErr("artifact missing or not a regular file")
	}
	in, err := os.Open(src) //nolint:gosec // G304: a path of the cache layout, checked by its hash.
	if err != nil {
		return toolchainErr("artifact unreadable")
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return fmt.Errorf("validate: private copy: %w", err)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700) //nolint:gosec // G302,G304: private directory of this process.
	if err != nil {
		return fmt.Errorf("validate: private copy: %w", err)
	}
	h := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(out, h), in)
	if err := out.Close(); cerr == nil {
		cerr = err
	}
	if cerr != nil {
		return fmt.Errorf("validate: private copy: %w", cerr)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return toolchainErr("artifact hash mismatch")
	}
	return os.Chmod(dst, mode)
}

// checkMirror refuses, in the provider mirror of the cache, any entry the lock
// does not name (T156): an unpacked package, another version or another
// provider of the namespace, a link. OpenTofu prefers what it finds there.
func checkMirror(mirror string, zips []string) error {
	info, err := os.Lstat(mirror) //nolint:gosec // G703: the mirror of the cache layout, under an absolute cache directory.
	switch {
	case errors.Is(err, fs.ErrNotExist) && len(zips) == 0:
		return nil
	case err != nil || !info.IsDir():
		return toolchainErr("provider mirror missing or not a directory")
	}
	files, dirs := map[string]bool{}, map[string]bool{}
	for _, z := range zips {
		files[z] = true
		for d := path.Dir(z); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	walk := func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return toolchainErr("provider mirror unreadable")
		}
		rel, err := filepath.Rel(mirror, p)
		if err != nil {
			return toolchainErr("provider mirror unreadable")
		}
		rel = filepath.ToSlash(rel)
		switch {
		case rel == ".":
			return nil
		case d.IsDir() && dirs[rel], d.Type().IsRegular() && files[rel]:
			return nil
		default:
			return toolchainErr("entry of the provider mirror not named by the lock")
		}
	}
	return filepath.WalkDir(mirror, walk) //nolint:gosec // G703: the mirror of the cache layout, walked without following links.
}

// hash1Zip is the dirhash Hash1 of the members of the zip at p: the "h1:"
// hash OpenTofu records in a .terraform.lock.hcl and checks against an
// unpacked package (golang.org/x/mod/sumdb/dirhash, HashZip).
func hash1Zip(p string) (string, error) {
	z, err := zip.OpenReader(p)
	if err != nil {
		return "", toolchainErr("provider archive unreadable")
	}
	defer func() { _ = z.Close() }()
	byName := map[string]*zip.File{}
	var names []string
	for _, f := range z.File {
		if strings.Contains(f.Name, "\n") || byName[f.Name] != nil {
			return "", toolchainErr("provider archive member name")
		}
		byName[f.Name] = f
		names = append(names, f.Name)
	}
	slices.Sort(names)
	summary := sha256.New()
	for _, n := range names {
		r, err := byName[n].Open()
		if err != nil {
			return "", toolchainErr("provider archive unreadable")
		}
		h := sha256.New()
		_, err = io.Copy(h, r)
		_ = r.Close()
		if err != nil {
			return "", toolchainErr("provider archive unreadable")
		}
		_, _ = fmt.Fprintf(summary, "%x  %s\n", h.Sum(nil), n)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(summary.Sum(nil)), nil
}

// LoadTools checks the whole lock (closed form) but copies and checks only the
// named tools (ADR 0017 D5): no mirror, plugin, wheel nor configuration. The
// verifier and the runner load z3 (and tofu) this way. Close removes the
// private copies.
func LoadTools(lock []byte, cacheDir string, names ...string) (*Toolchain, error) {
	if len(names) == 0 {
		return nil, toolchainErr("no tool named")
	}
	if !filepath.IsAbs(cacheDir) {
		return nil, toolchainErr("cache directory is not absolute")
	}
	if info, err := os.Stat(cacheDir); err != nil || !info.IsDir() || !ownedPrivate(info) {
		return nil, toolchainErr("cache directory missing, owned by another user or writable by others")
	}
	lf, err := parseLock(lock)
	if err != nil {
		return nil, err
	}
	byName := map[string]lockTool{}
	for _, t := range lf.Tools {
		if t.Kind == "tool" {
			byName[t.Name] = t
		}
	}
	for _, n := range names {
		if _, ok := byName[n]; !ok {
			return nil, toolchainErr("tool not in the lock")
		}
	}
	dir, err := toolexec.NewPrivateDir()
	if err != nil {
		return nil, fmt.Errorf("validate: private directory: %w", err)
	}
	sum := sha256.Sum256(lock)
	tc := &Toolchain{tools: map[string]toolexec.Tool{}, providers: map[string]lockProvider{}, private: dir.Path(), dir: dir, lockSHA256: hex.EncodeToString(sum[:])}
	for _, n := range names {
		if _, done := tc.tools[n]; done {
			continue
		}
		t := byName[n]
		dst := filepath.Join(tc.private, "bin", t.Name)
		if err := copyChecked(filepath.Join(cacheDir, cacheTools, t.Name, t.Version, t.Binary), dst, t.BinarySHA256, 0o500); err != nil {
			_ = tc.Close()
			return nil, err
		}
		tc.tools[t.Name] = toolexec.Tool{Name: t.Name, Version: t.Version, Path: dst, SHA256: t.BinarySHA256}
	}
	return tc, nil
}

// LoadToolchain checks the lock (closed form) and, in cacheDir laid out by
// scripts/iac-tools.sh, every artifact it names: each tool, tflint plugin and
// provider archive is copied, hash checked, to a private read-only directory
// it is then used from; the mirror of the cache holds nothing the lock does
// not name, and the h1 hash of each provider is the one of its checked zip.
// Close removes the private copies.
func LoadToolchain(lock []byte, cacheDir string) (*Toolchain, error) {
	if !filepath.IsAbs(cacheDir) {
		return nil, toolchainErr("cache directory is not absolute")
	}
	// Obligation (hi): a cache that another user owns or can write is refused.
	if info, err := os.Stat(cacheDir); err != nil || !info.IsDir() || !ownedPrivate(info) { //nolint:gosec // G703: the absolute cache directory of the toolchain, checked here.
		return nil, toolchainErr("cache directory missing, owned by another user or writable by others")
	}
	lf, err := parseLock(lock)
	if err != nil {
		return nil, err
	}
	// The private copy is a PrivateDir token (obligation (ig)): the one
	// read-only entry of every run.
	dir, err := toolexec.NewPrivateDir()
	if err != nil {
		return nil, fmt.Errorf("validate: private directory: %w", err)
	}
	private := dir.Path()
	sum := sha256.Sum256(lock)
	tc := &Toolchain{tools: map[string]toolexec.Tool{}, providers: map[string]lockProvider{}, private: private, dir: dir, lockSHA256: hex.EncodeToString(sum[:])}
	fail := func(err error) (*Toolchain, error) {
		_ = tc.Close()
		return nil, err
	}
	for _, t := range lf.Tools {
		if t.Kind == "tflint-plugin" {
			rel := filepath.Join(filepath.FromSlash(t.PluginSource), t.Version, t.Binary)
			if err := copyChecked(filepath.Join(cacheDir, cachePlugins, rel), filepath.Join(tc.PluginDir(), rel), t.BinarySHA256, 0o500); err != nil {
				return fail(err)
			}
			continue
		}
		dst := filepath.Join(private, "bin", t.Name)
		if err := copyChecked(filepath.Join(cacheDir, cacheTools, t.Name, t.Version, t.Binary), dst, t.BinarySHA256, 0o500); err != nil {
			return fail(err)
		}
		tc.tools[t.Name] = toolexec.Tool{Name: t.Name, Version: t.Version, Path: dst, SHA256: t.BinarySHA256}
	}
	zips := make([]string, 0, len(lf.Providers))
	for _, p := range lf.Providers {
		zips = append(zips, p.Source+"/"+providerZip(providerRe.FindStringSubmatch(p.Source)[1], p.Version))
	}
	if err := checkMirror(filepath.Join(cacheDir, cacheMirror), zips); err != nil {
		return fail(err)
	}
	for i, p := range lf.Providers {
		rel := filepath.FromSlash(zips[i])
		dst := filepath.Join(tc.MirrorDir(), rel)
		if err := copyChecked(filepath.Join(cacheDir, cacheMirror, rel), dst, p.SHA256, 0o400); err != nil {
			return fail(err)
		}
		h1, err := hash1Zip(dst)
		if err != nil {
			return fail(err)
		}
		if h1 != p.H1 {
			return fail(toolchainErr("provider h1 mismatch"))
		}
		tc.providers[p.Source] = p
	}
	if err := tc.loadCheckov(lf.Checkov, cacheDir); err != nil {
		return fail(err)
	}
	// The mirror-only CLI configuration, read-only in the private copy
	// (obligation (hr)): tofu reads no other.
	cfg, err := TofuCLIConfig(tc.MirrorDir())
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(tc.cliConfigPath(), cfg, 0o400); err != nil {
		return fail(fmt.Errorf("validate: CLI configuration: %w", err))
	}
	if err := os.WriteFile(tc.tflintConfigPath(), tflintConfig(lf), 0o400); err != nil {
		return fail(fmt.Errorf("validate: tflint configuration: %w", err))
	}
	return tc, nil
}

// tool is Tool on a toolchain that may be nil (no tool at all).
func (tc *Toolchain) tool(name string) (toolexec.Tool, bool) {
	if tc == nil {
		return toolexec.Tool{}, false
	}
	return tc.Tool(name)
}

// tofuEnv, tflintEnv and tflintConfigPath are nil-safe: a nil toolchain runs
// no tool.
func (tc *Toolchain) tofuEnv() []string {
	if tc == nil {
		return nil
	}
	return tc.TofuEnv()
}

func (tc *Toolchain) tflintEnv() []string {
	if tc == nil {
		return nil
	}
	return tc.TFLintEnv()
}

// tflintConfigPath is the tflint configuration of the private copy: the
// rulesets of the lock, local modules inspected; the tree never brings its
// own (D7).
func (tc *Toolchain) tflintConfigPath() string {
	if tc == nil {
		return ""
	}
	return filepath.Join(tc.private, "tflint.hcl")
}

// Tool returns the locked tool name, run from its private copy.
func (tc *Toolchain) Tool(name string) (toolexec.Tool, bool) {
	t, ok := tc.tools[name]
	return t, ok
}

// ReadOnlyRoots is the private copy (binaries, plugins, mirror, CLI
// configuration), for toolexec.Spec.ReadOnly (ADR 0015 D11).
func (tc *Toolchain) ReadOnlyRoots() []toolexec.PrivateDir {
	if tc == nil || tc.dir.Path() == "" {
		return nil
	}
	return []toolexec.PrivateDir{tc.dir}
}

// cliConfigPath is the CLI configuration of OpenTofu in the private copy.
func (tc *Toolchain) cliConfigPath() string { return filepath.Join(tc.private, "tofu.tfrc") }

// TofuEnv is the environment of an OpenTofu run: the CLI configuration of
// the private copy, mirror only, and no checkpoint (obligation (hr)).
func (tc *Toolchain) TofuEnv() []string {
	return []string{"TF_CLI_CONFIG_FILE=" + tc.cliConfigPath(), "CHECKPOINT_DISABLE=1", "TF_IN_AUTOMATION=1"}
}

// TFLintEnv is the environment of a tflint run: the private copy of the
// rulesets (obligation (hr)).
func (tc *Toolchain) TFLintEnv() []string { return []string{"TFLINT_PLUGIN_DIR=" + tc.PluginDir()} }

// PluginDir is the private copy of the tflint plugins (TFLINT_PLUGIN_DIR).
func (tc *Toolchain) PluginDir() string { return filepath.Join(tc.private, "plugins") }

// MirrorDir is the private provider mirror, for TofuCLIConfig: the locked
// zips, copied and checked, and nothing else.
func (tc *Toolchain) MirrorDir() string { return filepath.Join(tc.private, "mirror") }

// ProviderLockFile renders the .terraform.lock.hcl of a root that requires
// sources, each pinned exactly in its required_providers: for each, the
// locked version, and the h1 hash of the package (which OpenTofu checks
// against an unpacked package of the mirror, T156) and zh hash of the zip.
// The chain writes it before tofu init -lockfile=readonly; it is never taken
// from the root itself. A source the lock does not name, or repeated, is
// refused; every value comes from the closed grammar of the lock.
func (tc *Toolchain) ProviderLockFile(sources ...string) ([]byte, error) {
	if len(sources) == 0 {
		return nil, toolchainErr("no provider for the lock file")
	}
	var b strings.Builder
	b.WriteString("# Rendered by Rempart from scripts/iac-tools.lock.json (ADR 0014 D15): never edited, never written by tofu.\n")
	seen := map[string]bool{}
	for _, s := range sources {
		p, ok := tc.providers[s]
		if !ok || seen[s] {
			return nil, toolchainErr("provider not in the lock, or repeated")
		}
		seen[s] = true
		b.WriteString("\nprovider \"" + p.Source + "\" {\n" +
			"  version     = \"" + p.Version + "\"\n" +
			"  constraints = \"" + p.Version + "\"\n" +
			"  hashes = [\n" +
			"    \"" + p.H1 + "\",\n" +
			"    \"zh:" + p.SHA256 + "\",\n" +
			"  ]\n}\n")
	}
	return []byte(b.String()), nil
}

// Close removes the private copies.
func (tc *Toolchain) Close() error {
	if tc == nil || tc.private == "" {
		return nil
	}
	if tc.dir.Path() != "" {
		return tc.dir.Remove() // sealed directories of Checkov given back first
	}
	return os.RemoveAll(tc.private) //nolint:gosec // G703: the private directory of a toolchain built by hand (tests).
}

// tflintConfig is the tflint configuration of the lock: each ruleset by its
// source and exact version (found in TFLINT_PLUGIN_DIR, never installed),
// local modules inspected. Every value comes from the closed grammar of the
// lock.
func tflintConfig(lf lockFile) []byte {
	var b strings.Builder
	b.WriteString("# Rendered by Rempart from scripts/iac-tools.lock.json (ADR 0014 D15).\nconfig {\n  call_module_type = \"local\"\n}\n")
	for _, t := range lf.Tools {
		if t.Kind != "tflint-plugin" {
			continue
		}
		name := strings.TrimPrefix(t.PluginSource, "github.com/terraform-linters/tflint-ruleset-")
		b.WriteString("\nplugin \"" + name + "\" {\n  enabled = true\n  version = \"" + t.Version + "\"\n  source  = \"" + t.PluginSource + "\"\n}\n")
	}
	return []byte(b.String())
}

// TofuCLIConfig is the OpenTofu CLI configuration of D15: providers of the
// hashicorp namespace from the file mirror only, no direct installation, no
// network mirror, no credentials. The mirror path is absolute, clean, and
// holds nothing that could leave or expand inside the HCL string.
func TofuCLIConfig(mirror string) ([]byte, error) {
	if !filepath.IsAbs(mirror) || filepath.Clean(mirror) != mirror || strings.ContainsAny(mirror, "\"\\$%") {
		return nil, toolchainErr("mirror path")
	}
	for _, r := range mirror {
		if r < 0x20 || r == 0x7f {
			return nil, toolchainErr("mirror path")
		}
	}
	return []byte("provider_installation {\n  filesystem_mirror {\n    path    = \"" + mirror + "\"\n" +
		"    include = [\"registry.opentofu.org/hashicorp/*\"]\n  }\n}\n"), nil
}
