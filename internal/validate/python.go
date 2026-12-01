package validate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// pythonRoot is the root under which the interpreter of the system is read
// (ADR 0016 D3): usr/bin/python3.<m> and usr/lib/python3.<m>. A variable for
// the tests of the package only: no environment variable changes it (T162).
var pythonRoot = "/"

// systemTrusted reports whether info is owned by root or the effective user,
// writable by neither group nor others, and neither setuid nor setgid (D3).
func systemTrusted(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
		return false
	}
	return info.Mode().Perm()&0o022 == 0 && info.Mode()&(fs.ModeSetuid|fs.ModeSetgid) == 0
}

// systemPython checks the interpreter pythonRoot/usr/bin/python3.<minor> and
// the directories it depends on (D3, T181), then copies it to dst, 0500,
// from the descriptor it checked; it returns the SHA-256 of the copy.
func systemPython(minor, dst string) (string, error) {
	if !slices.Contains(checkovMinors, minor) {
		return "", toolchainErr("python minor")
	}
	for _, d := range []string{"", "usr", "usr/bin", "usr/lib", "usr/lib/python" + minor, "usr/lib/python" + minor + "/lib-dynload"} {
		info, err := os.Lstat(filepath.Join(pythonRoot, d))
		if err != nil || !info.IsDir() || !systemTrusted(info) {
			return "", toolchainErr("python directory")
		}
	}
	src := filepath.Join(pythonRoot, "usr/bin/python"+minor)
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: the interpreter of the system, a fixed path.
	if err != nil {
		return "", toolchainErr("python interpreter missing")
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || !systemTrusted(info) {
		return "", toolchainErr("python interpreter not trusted")
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700) //nolint:gosec // G302,G304: private directory of this process.
	if err != nil {
		return "", fmt.Errorf("validate: interpreter copy: %w", err)
	}
	h := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(out, h), in)
	if err := out.Close(); cerr == nil {
		cerr = err
	}
	if cerr == nil {
		cerr = os.Chmod(dst, 0o500) //nolint:gosec // G302: an interpreter, read and run by its owner only.
	}
	if cerr != nil {
		_ = os.Remove(dst)
		return "", fmt.Errorf("validate: interpreter copy: %w", cerr)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writePyvenv writes the fixed pyvenv.cfg of the private copy (D3), 0400:
// the interpreter ignores the site-packages of the system.
func writePyvenv(dir, minor string) error {
	if !slices.Contains(checkovMinors, minor) {
		return toolchainErr("python minor")
	}
	body := "home = /usr/bin\ninclude-system-site-packages = false\nversion = " + minor + "\n"
	p := filepath.Join(dir, "pyvenv.cfg")
	if err := os.WriteFile(p, []byte(body), 0o400); err != nil {
		return fmt.Errorf("validate: pyvenv.cfg: %w", err)
	}
	return nil
}
