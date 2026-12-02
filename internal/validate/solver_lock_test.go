package validate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/amezianechayer/rempart/scripts"
)

// Frozen identity of the solver (ADR 0017 D5): changing Z3 changes this file,
// so it goes through a visible tests phase, the human check of H-tools-lock
// (Z3 publishes no signature, Q5) and the code owners.
const (
	pinnedZ3Version      = "5.4.1"
	pinnedZ3URL          = "https://github.com/Z3Prover/z3/releases/download/z3-5.4.1/z3-5.4.1-x64-glibc-2.39.zip"
	pinnedZ3ArchiveSHA   = "b548bac48ef2452b4e09ea2945cf4b011d5f43fcf39e4799df268ee7e0769d85"
	pinnedZ3Member       = "z3-5.4.1-x64-glibc-2.39/bin/z3"
	pinnedZ3BinarySHA256 = "2bb3e9e79cf9e256ac703f5c7cfb5e68958bdb74a372275ecd59828446f4a59e"
)

// TestSolverPinned proves D5 of ADR 0017 on the embedded lock: the z3 entry
// is exactly the release, archive, member and binary relevés in P1 (H1 to
// H3), under its tag, unsigned with a note naming its MIT license.
func TestSolverPinned(t *testing.T) {
	lf, err := parseLock(scripts.IaCToolsLock)
	if err != nil {
		t.Fatalf("embedded lock refused: %v", err)
	}
	var z3 *lockTool
	for i := range lf.Tools {
		if lf.Tools[i].Name == "z3" {
			z3 = &lf.Tools[i]
		}
	}
	if z3 == nil {
		t.Fatal("no z3 in the lock")
	}
	got := map[string]string{
		"version": z3.Version, "url": z3.URL, "sha256": z3.SHA256, "member": z3.Member,
		"binary_sha256": z3.BinarySHA256, "tag": z3.Tag, "binary": z3.Binary, "archive": z3.Archive, "kind": z3.Signature.Kind,
	}
	want := map[string]string{
		"version": pinnedZ3Version, "url": pinnedZ3URL, "sha256": pinnedZ3ArchiveSHA, "member": pinnedZ3Member,
		"binary_sha256": pinnedZ3BinarySHA256, "tag": "z3-" + pinnedZ3Version, "binary": "z3", "archive": "zip", "kind": "none",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("z3 %s = %q, want %q", k, got[k], w)
		}
	}
}

// TestLoadToolsSubset proves the partial loading of D5: LoadTools checks the
// whole lock but copies and checks only the named tools, without the
// mirror, the plugins nor Checkov; an unknown name, or a named tool changed
// in the cache, is refused.
func TestLoadToolsSubset(t *testing.T) {
	f := newFixture(t)
	lock, err := json.Marshal(f.lock)
	if err != nil {
		t.Fatal(err)
	}
	// Neither the mirror, the plugins nor the wheels are needed for z3.
	for _, d := range []string{"mirror", "tflint-plugins", "wheels"} {
		if err := os.RemoveAll(filepath.Join(f.cache, d)); err != nil {
			t.Fatal(err)
		}
	}
	tc, err := LoadTools(lock, f.cache, "z3")
	if err != nil {
		t.Fatalf("LoadTools z3: %v", err)
	}
	defer func() { _ = tc.Close() }()
	if z, ok := tc.tool("z3"); !ok || z.Version != "5.4.1" || z.SHA256 != hexSum([]byte("#!/bin/sh\necho z3\n")) {
		t.Errorf("z3 tool %+v (%v), want the checked private copy", z, ok)
	}
	if _, ok := tc.tool("tofu"); ok {
		t.Error("tofu loaded, want only the named tools")
	}
	if _, err := LoadTools(lock, f.cache, "nope"); err == nil {
		t.Error("unknown tool name accepted")
	}
	if _, err := LoadTools(lock, f.cache); err == nil {
		t.Error("no tool named accepted")
	}
	p := filepath.Join(f.cache, "tools", "z3", "5.4.1", "z3")
	if err := os.Chmod(p, 0o700); err != nil { //nolint:gosec // G302: the fake cached binary stays executable by its owner.
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho evil\n"), 0o500); err != nil { //nolint:gosec // G306: a cached binary is executable by its owner.
		t.Fatal(err)
	}
	if _, err := LoadTools(lock, f.cache, "z3"); err == nil {
		t.Error("z3 changed in the cache accepted")
	}
}
