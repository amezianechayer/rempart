package validate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakePythonRoot builds, under a fresh directory, the tree D3 of ADR 0016
// reads: usr/bin/python3.11 and usr/lib/python3.11, owned by the test, no
// group or other write. pythonRoot points at it until the test ends.
func fakePythonRoot(t *testing.T) (string, []byte) {
	t.Helper()
	root := t.TempDir()
	body := []byte("#!/bin/false\nfake interpreter\n")
	for _, d := range []string{"usr/bin", "usr/lib/python3.11/lib-dynload"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil { //nolint:gosec // G301: the modes of a system tree.
			t.Fatal(err)
		}
	}
	for _, d := range []string{root, filepath.Join(root, "usr"), filepath.Join(root, "usr/lib"), filepath.Join(root, "usr/lib/python3.11")} {
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // G302: the modes of a system tree.
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "usr/bin/python3.11"), body, 0o755); err != nil { //nolint:gosec // G306: an interpreter.
		t.Fatal(err)
	}
	saved := pythonRoot
	pythonRoot = root
	t.Cleanup(func() { pythonRoot = saved })
	return root, body
}

// TestCheckovInterpreterCopied proves D3 of ADR 0016: the interpreter of the
// system is copied, 0500, and its SHA-256 is the one of the copy; the
// pyvenv.cfg of the private copy is fixed, 0400.
func TestCheckovInterpreterCopied(t *testing.T) {
	_, body := fakePythonRoot(t)
	dst := filepath.Join(t.TempDir(), "python3")
	sum, err := systemPython("3.11", dst)
	if err != nil {
		t.Fatalf("systemPython = %v, want the copy", err)
	}
	got, err := os.ReadFile(dst) //nolint:gosec // G304: the copy of the test.
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("copy %q, %v; want the interpreter", got, err)
	}
	if sum != hexSum(body) {
		t.Errorf("sum %s, want %s", sum, hexSum(body))
	}
	if info, err := os.Lstat(dst); err != nil || info.Mode().Perm() != 0o500 || !info.Mode().IsRegular() {
		t.Errorf("copy mode %v, %v; want a regular file 0500", info.Mode(), err)
	}
	dir := t.TempDir()
	if err := writePyvenv(dir, "3.11"); err != nil {
		t.Fatalf("writePyvenv = %v", err)
	}
	cfg := filepath.Join(dir, "pyvenv.cfg")
	b, err := os.ReadFile(cfg) //nolint:gosec // G304: the file of the test.
	if want := "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11\n"; err != nil || string(b) != want {
		t.Errorf("pyvenv.cfg %q, %v; want %q", b, err, want)
	}
	if info, err := os.Lstat(cfg); err != nil || info.Mode().Perm() != 0o400 {
		t.Errorf("pyvenv.cfg mode %v, %v; want 0400", info.Mode(), err)
	}
	if err := writePyvenv(t.TempDir(), "3.13"); !errors.Is(err, ErrToolchain) {
		t.Errorf("writePyvenv 3.13 = %v, want ErrToolchain", err)
	}
}

// TestCheckovInterpreterRefused proves D3 of ADR 0016 against T181: an
// interpreter a third party can change (by its mode, its owner, a link, a
// directory above it or its standard library) is refused, as is a minor the
// host lacks; nothing is copied.
func TestCheckovInterpreterRefused(t *testing.T) {
	chmod := func(rel string, mode os.FileMode) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			t.Helper()
			if err := os.Chmod(filepath.Join(root, rel), mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := map[string]struct {
		mutate func(*testing.T, string)
		minor  string
	}{
		"writable_by_others": {mutate: chmod("usr/bin/python3.11", 0o757)},
		"writable_by_group":  {mutate: chmod("usr/bin/python3.11", 0o775)},
		"setuid":             {mutate: chmod("usr/bin/python3.11", os.ModeSetuid|0o755)},
		"dir_writable":       {mutate: chmod("usr/bin", 0o777)},
		"stdlib_writable":    {mutate: chmod("usr/lib/python3.11", 0o777)},
		"usr_lib_writable":   {mutate: chmod("usr/lib", 0o777)},
		"dynload_writable":   {mutate: chmod("usr/lib/python3.11/lib-dynload", 0o777)},
		"minor_absent":       {mutate: func(*testing.T, string) {}, minor: "3.12"},
		"other_owner": {mutate: func(t *testing.T, root string) {
			t.Helper()
			if os.Geteuid() != 0 {
				t.Skip("changing the owner of a file needs root")
			}
			if err := os.Chown(filepath.Join(root, "usr/bin/python3.11"), 12345, 12345); err != nil {
				t.Fatal(err)
			}
		}},
		"link": {mutate: func(t *testing.T, root string) {
			t.Helper()
			p := filepath.Join(root, "usr/bin/python3.11")
			if err := os.Rename(p, filepath.Join(root, "usr/bin/real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real", p); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root, _ := fakePythonRoot(t)
			c.mutate(t, root)
			minor := c.minor
			if minor == "" {
				minor = "3.11"
			}
			dst := filepath.Join(t.TempDir(), "python3")
			if _, err := systemPython(minor, dst); !errors.Is(err, ErrToolchain) {
				t.Fatalf("systemPython = %v, want ErrToolchain", err)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a refused interpreter left a copy: %v", err)
			}
		})
	}
}
